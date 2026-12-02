//! The `ioctl(2)` framework (Stage 5): per-fd-kind dispatch.
//!
//! **Native mechanism.** `ioctl` is the Unix junk drawer: every fd kind
//! answers its own request set — terminals take `TCGETS`/`TCSETS`/`TIOCGWINSZ`/
//! `TIOCGPGRP` (termios, window size, job control), pipes answer `FIONREAD`
//! with their buffered byte count, sockets take `FIONBIO`/`FIOASYNC` and
//! `FIONREAD`, regular files answer `FIONREAD` with `size - position`. An
//! unknown request on any fd fails `ENOTTY`; a request valid for another fd
//! kind usually fails `ENOTTY` too (`man 2 ioctl` documents no generic
//! behavior — it is whatever `f_op->unlocked_ioctl` does).
//!
//! **gVisor's approach.** The Sentry implements a full terminal in user
//! space (`pkg/sentry/fsimpl/devpts`, `pkg/sentry/fs/tty.go`): guest termios
//! and window size live in the Sentry, ioctls never reach a host tty, and a
//! pty pair is two endpoints of Sentry state. Pass-through to a host
//! terminal would leak host state into the sandbox and let the guest mutate
//! the Sentry's own console.
//!
//! **Our approach.** We do not build a devpts (a later stage could). Instead
//! the dispatch mirrors the kernel's per-kind table, and stdio entries —
//! which Stage 1 defined as "the supervisor's identically-numbered fds" —
//! CONTINUE the *known terminal group* so the real host terminal answers when
//! there is one (and the kernel hands back an honest `ENOTTY` on pipes,
//! which is exactly what the test harness uses). Arbitrary ioctls are never
//! forwarded: only the enumerated terminal set, so the guest cannot probe
//! or mutate the host fd with requests we did not vet. Divergences from
//! gVisor, recorded in `docs/design/stage-5-boundaries.md`: guest termios
//! changes mutate the CLI's terminal when stdio is a tty (no devpts to
//! isolate them; the supervisor restores the termios around interactive
//! runs), and terminal state is host-wide rather than per-session.

use microvisor_abi::errno;

use crate::child_mem;
use crate::fs::FdEntry;
use crate::handlers::{errno_of, Kernel};
use crate::seccomp::Response;
use crate::task::Task;
use crate::trace;

// -- Terminal ioctls (asm-generic/ioctls.h numbers, valid on x86_64). --------
/// Get termios.
const TCGETS: u64 = 0x5401;
/// Set termios (also TCSADRAIN/TCSAFLUSH: no input queue of our own to drain,
/// and the real terminal handles draining when stdio is a tty).
const TCSETS: u64 = 0x5402;
const TCSETSW: u64 = 0x5403;
const TCSETSF: u64 = 0x5404;
/// Exclusive-mode latch.
const TIOCEXCL: u64 = 0x540C;
const TIOCNXCL: u64 = 0x540D;
/// Foreground process group (job control).
const TIOCGPGRP: u64 = 0x540F;
const TIOCSPGRP: u64 = 0x5410;
/// Window size.
const TIOCGWINSZ: u64 = 0x5413;
const TIOCSWINSZ: u64 = 0x5414;
/// Controlling session id.
const TIOCGSID: u64 = 0x5429;

// -- Generic fd ioctls (asm-generic). ----------------------------------------
/// Readable byte count. `TIOCINQ` is the same number.
const FIONREAD: u64 = 0x541B;
/// Set/clear nonblocking on the open description (arg: `int *`).
const FIONBIO: u64 = 0x5421;
/// Async I/O notification — accepted as a no-op (we never send SIGIO).
const FIOASYNC: u64 = 0x5452;

/// The terminal requests that stdio/real fds may CONTINUE to the host. The
/// guest cannot execute any other ioctl against a host fd: everything
/// outside this list is answered `ENOTTY` without touching the kernel.
const TERMINAL_CONTINUE: [u64; 12] = [
    TCGETS,
    TCSETS,
    TCSETSW,
    TCSETSF,
    TIOCEXCL,
    TIOCNXCL,
    TIOCGPGRP,
    TIOCSPGRP,
    TIOCGWINSZ,
    TIOCSWINSZ,
    TIOCGSID,
    FIONREAD,
];

/// `ioctl(fd, request, arg)` — route by fd kind.
///
/// # Errors
/// `EBADF` (unknown fd), `EFAULT` (unreadable `FIONBIO` arg or unwritable
/// output buffer), `ENOTTY` (request the fd kind does not take), `EINVAL`
/// (malformed argument); terminal requests on stdio CONTINUE and so take
/// their errors from the real kernel.
pub fn sys_ioctl(k: &Kernel, t: &Task, fd: u64, request: u64, arg: u64) -> Response {
    let fd = fd as u32 as i32;
    let files = t.proc_.files.lock().unwrap();
    let Some(slot) = files.slot(fd) else {
        return Response::ReturnErrno(errno::EBADF);
    };
    match &slot.entry {
        // Stdio and pre-jump real fds are backed by identically-numbered
        // host fds: let the kernel execute the vetted terminal set for
        // real (real tty answers; pipe/file answer ENOTTY themselves).
        FdEntry::Stdio { .. } | FdEntry::RealFd { .. } => {
            if TERMINAL_CONTINUE.contains(&request) {
                trace!("ioctl fd={fd} req={request:#x} -> CONTINUE (terminal set)");
                Response::Continue
            } else {
                Response::ReturnErrno(errno::ENOTTY)
            }
        }
        // Regular files: FIONREAD reports size − position, like the kernel's
        // generic path; no other request exists for files.
        FdEntry::File { file } => {
            if request != FIONREAD {
                return Response::ReturnErrno(errno::ENOTTY);
            }
            let stat = match k.gofer.lock().unwrap().getattr_fid(file.fid) {
                Ok(s) => s,
                Err(e) => return Response::ReturnErrno(errno_of(&e)),
            };
            // x86_64 struct stat: st_size (i64) at byte offset 48.
            let size = stat
                .get(48..56)
                .and_then(|b| b.try_into().ok())
                .map(i64::from_le_bytes)
                .unwrap_or(0);
            let pos = *file.offset.lock().unwrap() as i64;
            let pending = (size - pos).max(0) as i32;
            write_i32(t, arg, pending)
        }
        // A pipe's buffered byte count is visible through both ends.
        FdEntry::PipeRead { inner } | FdEntry::PipeWrite { inner } => {
            if request != FIONREAD {
                return Response::ReturnErrno(errno::ENOTTY);
            }
            let pending = inner.queue.lock().unwrap().buf.len() as i32;
            write_i32(t, arg, pending)
        }
        FdEntry::Socket(entry) => socket_ioctl(k, t, fd, request, arg, entry),
        // Directories and the Sentry-synthesized fd kinds answer no ioctls.
        _ => Response::ReturnErrno(errno::ENOTTY),
    }
}

/// Socket ioctls: `FIONBIO` mirrors the flag into the slot status (and the
/// socket entry, which carries its own copy — see `sys_fcntl`), `FIOASYNC`
/// is a documented no-op, `FIONREAD` reports the TCP receive queue.
fn socket_ioctl(
    k: &Kernel,
    t: &Task,
    fd: i32,
    request: u64,
    arg: u64,
    entry: &crate::fs::SocketEntry,
) -> Response {
    match request {
        FIONBIO => {
            let arg = match read_i32(t, arg) {
                Ok(v) => v,
                Err(e) => return Response::ReturnErrno(e),
            };
            let mut files = t.proc_.files.lock().unwrap();
            let slot = files.slot_mut(fd).expect("socket slot present");
            // FIONBIO semantics: arg != 0 sets O_NONBLOCK, 0 clears it.
            const O_NONBLOCK: u32 = 0o4000;
            if arg != 0 {
                slot.status |= O_NONBLOCK;
            } else {
                slot.status &= !O_NONBLOCK;
            }
            if let FdEntry::Socket(sock) = &mut slot.entry {
                sock.nonblocking = arg != 0;
            }
            trace!("ioctl FIONBIO fd={fd} nonblock={}", arg != 0);
            Response::ReturnValue(0)
        }
        FIOASYNC => Response::ReturnValue(0),
        FIONREAD if entry.kind == crate::fs::SockKind::Tcp => {
            let mut net = k.net.lock().unwrap();
            let Some(ns) = net.as_mut() else {
                return Response::ReturnErrno(errno::EBADF);
            };
            let pending = ns.tcp_recv_queue(entry.handle) as i32;
            write_i32(t, arg, pending)
        }
        _ => Response::ReturnErrno(errno::ENOTTY),
    }
}

/// Write one i32 result into the child's ioctl output buffer.
fn write_i32(t: &Task, ptr: u64, value: i32) -> Response {
    if ptr == 0 {
        return Response::ReturnErrno(errno::EFAULT);
    }
    match child_mem::write(t.mem_pid(), ptr, &value.to_le_bytes()) {
        Ok(()) => Response::ReturnValue(0),
        Err(e) => Response::ReturnErrno(errno_of(&e)),
    }
}

/// Read one i32 ioctl argument (a `int *`) from the child.
fn read_i32(t: &Task, ptr: u64) -> Result<i32, i32> {
    if ptr == 0 {
        return Err(errno::EFAULT);
    }
    let raw = child_mem::read(t.mem_pid(), ptr, 4).map_err(|e| errno_of(&e))?;
    Ok(i32::from_le_bytes(raw.try_into().unwrap()))
}
