//! Seccomp primitives: classic-BPF filter construction and the
//! `SECCOMP_RET_USER_NOTIF` notification channel.
//!
//! This module plays the role that gVisor's *platform* layer plays in the
//! real Sentry ([`pkg/sentry/platform`](https://github.com/google/gvisor/tree/master/pkg/sentry/platform)):
//! the mechanism that moves a syscall out of the sandboxed process and into
//! our supervisor. See `docs/stages/stage-0-foundations.md` for the full
//! explanation of the channel; this file adds what Stage 1 needs:
//!
//! - [`FilterPolicy::TrapAllExcept`]: the sandbox filter. Stage 0 trapped one
//!   syscall; Stage 1 traps **everything** except a tiny allow-list, because a
//!   user-space kernel must see every syscall to virtualize it.
//! - [`Response::Continue`]: some syscalls (`arch_prctl`, `exit_group`, ...)
//!   must genuinely execute in the sandboxed thread; seccomp-notify cannot
//!   perform them remotely, so we tell the kernel to run them for real.
//!
//! Concurrency note: `SECCOMP_IOCTL_NOTIF_RECV` *blocks* when the queue is
//! empty, and whether `O_NONBLOCK` turns that into `EAGAIN` is
//! kernel-version-dependent (we observed it blocking on a 5.15 kernel).
//! Stage 21 therefore never relies on non-blocking RECV either: a single
//! accept-loop task (`supervisor::accept_loop`) owns the notification fd
//! through `tokio::io::unix::AsyncFd`, and issues exactly one RECV per
//! readiness notification. With one consumer, "fd is readable" implies "the
//! queue is non-empty", so that RECV cannot block; the oneshot readiness
//! registration is cleared after every attempt, which re-arms it — a
//! still-readable fd fires again immediately, draining the queue one
//! notification per iteration.

use std::io;
use std::mem::size_of;
use std::os::unix::io::RawFd;

// ---------------------------------------------------------------------------
// 1. Kernel ABI constants (transcribed; see stage-0 doc for why)
// ---------------------------------------------------------------------------

/// `seccomp(2)` operation: install a classic-BPF filter program.
const SECCOMP_SET_MODE_FILTER: i32 = 1;
/// Create a notification listener fd and return it from `seccomp()`.
const SECCOMP_FILTER_FLAG_NEW_LISTENER: i32 = 1 << 3;
/// seccomp return value: terminate the whole process (fail-closed default for
/// a wrong-architecture frame).
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
/// seccomp return value: queue a notification and block the caller.
const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
/// Seccomp action that reports `PTRACE_EVENT_SECCOMP` to an attached tracer.
///
/// Avisor uses this only for PID-lifecycle calls whose real kernel side
/// effects are required but whose arguments/results contain guest PIDs.
const SECCOMP_RET_TRACE: u32 = 0x7ff0_0000;
/// seccomp return value: run the syscall normally.
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
/// Response flag: ignore `val`/`error` and execute the syscall for real
/// (kernel >= 5.9). This is how thread-local and address-space syscalls that
/// the supervisor cannot perform remotely still take effect.
const SECCOMP_USER_NOTIF_FLAG_CONTINUE: u32 = 1;
/// `audit.h` architecture tag for little-endian 64-bit x86.
const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
/// Offsets into `struct seccomp_data` for the BPF loads.
const SECCOMP_DATA_NR_OFFSET: u32 = 0;
const SECCOMP_DATA_ARCH_OFFSET: u32 = 4;

// Classic-BPF opcodes (`linux/bpf_common.h`).
const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

/// Build one classic-BPF statement (`BPF_STMT(code, k)`).
const fn bpf_stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter { code, jt: 0, jf: 0, k }
}

/// Build one classic-BPF conditional jump (`BPF_JUMP(code, k, jt, jf)`).
const fn bpf_jump(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

// ---------------------------------------------------------------------------
// 2. The filter program
// ---------------------------------------------------------------------------

/// What the filter should do with a syscall that is not in its list.
#[derive(Clone, Copy)]
pub enum FilterPolicy<'a> {
    /// Trap **everything** except these syscalls. The Stage 1 sandbox policy:
    /// a user-space kernel must observe every syscall to virtualize it. The
    /// allow-list exists only for syscalls the sandboxed child itself needs
    /// *between installing the filter and jumping to the program entry*
    /// (the fd handoff) — every entry is a documented, deliberate hole.
    TrapAllExcept(&'a [i32]),
    /// Trap ordinary syscalls through user notification, but route the
    /// listed PID-lifecycle calls through a narrow ptrace return translator.
    TrapAllExceptWithTrace {
        /// Calls that execute without either interception mechanism.
        allow: &'a [i32],
        /// Calls reported as `PTRACE_EVENT_SECCOMP`.
        trace: &'a [i32],
    },
}

/// Build the classic-BPF program for `policy`.
///
/// Generated shape (x86_64 guard first, as in Stage 0):
///
/// ```text
///   if arch != AUDIT_ARCH_X86_64:   return KILL_PROCESS
///   if nr <matches the policy list>: return <policy action>
///   otherwise:                       return <the other action>
/// ```
fn build_filter_program(policy: &FilterPolicy) -> Vec<libc::sock_filter> {
    if let FilterPolicy::TrapAllExceptWithTrace { allow, trace } = policy {
        let mut prog = Vec::with_capacity(allow.len() * 2 + trace.len() * 2 + 5);
        prog.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, SECCOMP_DATA_ARCH_OFFSET));
        prog.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0));
        prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
        prog.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, SECCOMP_DATA_NR_OFFSET));
        // A one-instruction skip keeps the control flow obvious: mismatch
        // skips the action, match falls into it.
        for nr in *trace {
            prog.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, *nr as u32, 0, 1));
            prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_TRACE));
        }
        for nr in *allow {
            prog.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, *nr as u32, 0, 1));
            prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        }
        prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF));
        return prog;
    }
    let list = match policy {
        FilterPolicy::TrapAllExcept(l) => *l,
        FilterPolicy::TrapAllExceptWithTrace { .. } => unreachable!("handled above"),
    };
    // BPF jump offsets are a single byte; refuse absurd lists rather than wrap.
    debug_assert!(list.len() <= 200, "too many syscalls for one BPF jump table");

    let mut prog = Vec::with_capacity(list.len() + 6);

    // -- Architecture check (fail closed on mismatch). ----------------------
    prog.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, SECCOMP_DATA_ARCH_OFFSET));
    prog.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0));
    prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));

    // -- Syscall-number comparisons. -----------------------------------------
    // Listed syscalls jump past the default return into the ALLOW return;
    // unlisted ones fall through to USER_NOTIF (the trap-all sandbox policy).
    prog.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, SECCOMP_DATA_NR_OFFSET));
    for (i, nr) in list.iter().enumerate() {
        let jt = (list.len() - i) as u8; // distance to the "listed" return
        prog.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, *nr as u32, jt, 0));
    }
    prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF));
    prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    prog
}

/// Owned notification-listener fd (see stage-0 doc for the full contract,
/// including why the sandboxed child must close its copy).
pub struct NotifyFd(RawFd);

impl NotifyFd {
    /// Borrow the raw fd, e.g. for `poll(2)`.
    pub fn raw(&self) -> RawFd {
        self.0
    }

    /// Duplicate the listener (`F_DUPFD_CLOEXEC`) so the accept loop's
    /// `tokio::io::unix::AsyncFd` can own a `'static` copy while the
    /// dispatcher keeps answering on the original raw fd. Both descriptors
    /// refer to the same kernel notification queue.
    pub fn dup(&self) -> io::Result<NotifyFd> {
        // SAFETY: fcntl duplicates our own live fd; the returned descriptor
        // is a fresh, independently owned reference to the same listener.
        let fd = unsafe { libc::fcntl(self.0, libc::F_DUPFD_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a valid, owned notification-listener fd with no
        // other owner in this process.
        Ok(unsafe { NotifyFd::from_raw(fd) })
    }

    /// Rebuild an owned `NotifyFd` from a raw fd received over SCM_RIGHTS.
    ///
    /// # Safety
    /// `fd` must be a valid, owned notification-listener fd with no other
    /// owner in this process (we will close it on drop).
    pub unsafe fn from_raw(fd: RawFd) -> Self {
        Self(fd)
    }
}

impl std::os::fd::AsRawFd for NotifyFd {
    fn as_raw_fd(&self) -> RawFd {
        self.0
    }
}

impl std::os::fd::AsFd for NotifyFd {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        // SAFETY: the fd is owned by `self` and outlives the borrow.
        unsafe { std::os::fd::BorrowedFd::borrow_raw(self.0) }
    }
}

impl Drop for NotifyFd {
    fn drop(&mut self) {
        // SAFETY: we own this fd, so closing it exactly once here is correct.
        unsafe {
            let _ = libc::close(self.0);
        }
    }
}

/// Install a `USER_NOTIF` filter with `policy` on the *calling* process and
/// return the notification listener fd. Inherited across `fork`, preserved
/// across `execve`.
///
/// # Errors
/// The OS error from `prctl`/`seccomp` (e.g. `EPERM` on kernels without
/// `NEW_LISTENER` support).
pub fn install_filter(policy: FilterPolicy<'_>) -> io::Result<NotifyFd> {
    // no_new_privs is mandatory for unprivileged filter installation; see the
    // stage-0 document for the full reasoning.
    // SAFETY: prctl with these arguments touches no userspace memory.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let mut prog = build_filter_program(&policy);
    let fprog = libc::sock_fprog {
        len: prog.len() as u16,
        filter: prog.as_mut_ptr(),
    };

    // SAFETY: the kernel copies `fprog` and the program during the call;
    // both outlive it and nothing is retained afterwards.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::c_long::from(SECCOMP_SET_MODE_FILTER),
            libc::c_long::from(SECCOMP_FILTER_FLAG_NEW_LISTENER),
            &fprog as *const libc::sock_fprog,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(NotifyFd(fd as RawFd))
}

// ---------------------------------------------------------------------------
// 3. The notification channel (unchanged from Stage 0 except Response::Continue)
// ---------------------------------------------------------------------------

/// Mirror of `struct seccomp_data` (`linux/seccomp.h`).
#[repr(C)]
#[derive(Default, Clone, Copy, Debug)]
pub struct SeccompData {
    /// Syscall number (x86_64 numbering, guarded by the arch check).
    pub nr: i32,
    /// `AUDIT_ARCH_*` tag of the caller.
    pub arch: u32,
    /// Address of the instruction after the `syscall` instruction.
    pub instruction_pointer: u64,
    /// The six syscall arguments as raw 64-bit words, in ABI order.
    pub args: [u64; 6],
}

/// Mirror of `struct seccomp_notif` (`linux/seccomp.h`): kernel → supervisor.
/// 80 bytes on x86_64; the ioctl number encodes the size, so a layout mistake
/// fails loudly.
#[repr(C)]
#[derive(Default)]
struct SeccompNotif {
    id: u64,
    pid: u32,
    flags: u32,
    data: SeccompData,
}

/// Mirror of `struct seccomp_notif_resp` (`linux/seccomp.h`): supervisor →
/// kernel. 24 bytes. `error != 0` fails the syscall (negative errno); else
/// `flags & CONTINUE` re-executes it; else it is skipped and returns `val`.
#[repr(C)]
#[derive(Default)]
struct SeccompNotifResp {
    id: u64,
    val: i64,
    error: i32,
    flags: u32,
}

// ioctl request numbers, computed from our own struct sizes so a layout
// mistake changes the number and fails instead of corrupting memory.
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

/// `_IOC(dir, type, nr, size)` from `asm-generic/ioctl.h` (generic encoding,
/// correct for x86_64).
const fn ioc(dir: u32, ty: u32, nr: u32, size: u32) -> u32 {
    (dir << 30) | (size << 16) | (ty << 8) | nr
}

/// `SECCOMP_IOC_MAGIC` is the ASCII character '!'.
const SECCOMP_IOC_MAGIC: u32 = b'!' as u32;

const SECCOMP_IOCTL_NOTIF_RECV: u32 =
    ioc(IOC_READ | IOC_WRITE, SECCOMP_IOC_MAGIC, 0, size_of::<SeccompNotif>() as u32);
const SECCOMP_IOCTL_NOTIF_SEND: u32 =
    ioc(IOC_READ | IOC_WRITE, SECCOMP_IOC_MAGIC, 1, size_of::<SeccompNotifResp>() as u32);
const SECCOMP_IOCTL_NOTIF_ID_VALID: u32 =
    ioc(IOC_WRITE, SECCOMP_IOC_MAGIC, 2, size_of::<u64>() as u32);

/// A decoded `seccomp_notif`: one trapped syscall, ready to be answered.
#[derive(Debug)]
pub struct Notification {
    /// Unique id; required to respond and to check liveness.
    pub id: u64,
    /// PID (in our namespace) of the task that made the syscall.
    pub pid: u32,
    /// Syscall number and raw arguments.
    pub data: SeccompData,
}

/// Dequeue the next trapped syscall. **Blocks** while no notification is
/// queued (see the module docs for why callers must not rely on O_NONBLOCK);
/// retries transparently on `EINTR`. The caller must be the queue's only
/// consumer and must have observed the fd readable first — that pairing is
/// what makes the ioctl return without blocking.
pub fn recv_notification(fd: RawFd) -> io::Result<Notification> {
    let mut notif = SeccompNotif::default();
    loop {
        // SAFETY: `notif` is a valid, correctly sized repr(C) buffer the
        // kernel fills in; `fd` is a live notify fd owned by the caller.
        let ret = unsafe { libc::ioctl(fd, SECCOMP_IOCTL_NOTIF_RECV as _, &mut notif) };
        if ret == 0 {
            break;
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
    Ok(Notification {
        id: notif.id,
        pid: notif.pid,
        data: notif.data,
    })
}

/// How the supervisor wants a trapped syscall to conclude.
#[derive(Debug)]
pub enum Response {
    /// Skip the syscall and inject `value` as its return value.
    ReturnValue(i64),
    /// Skip the syscall and fail it with the given errno (passed positive,
    /// e.g. `ENOSYS`; negated for the wire format here).
    ReturnErrno(i32),
    /// Let the kernel execute the syscall for real
    /// (`SECCOMP_USER_NOTIF_FLAG_CONTINUE`, kernel >= 5.9). Required for
    /// syscalls whose effect is tied to the calling thread (`arch_prctl`,
    /// `set_tid_address`, ...) or to the caller's exit (`exit_group`), which
    /// the supervisor cannot perform on the child's behalf.
    Continue,
}

impl Response {
    /// Whether this response interrupted the guest so a trusted child-side
    /// trampoline can perform the real operation.
    ///
    /// The memory-materialization paths (`mmap`/`mprotect`/`mremap` staging)
    /// signal acceptance with `EINTR`; the trampoline then replaces the saved
    /// return value with the real result. This is therefore the Sentry's only
    /// synchronous success signal for those paths, and the point at which it
    /// records the mapping in the address-space model.
    pub fn is_staged(&self) -> bool {
        matches!(self, Self::ReturnErrno(e) if *e == avisor_abi::errno::EINTR)
    }
}

/// Answer a previously received notification.
///
/// # Errors
/// `ENOENT` means the trapped task died between `RECV` and `SEND`; callers
/// usually treat that as "nothing left to answer".
pub fn respond(fd: RawFd, id: u64, response: Response) -> io::Result<()> {
    let mut resp = SeccompNotifResp {
        id,
        ..Default::default()
    };
    match response {
        Response::ReturnValue(value) => {
            resp.val = value;
            resp.error = 0;
            resp.flags = 0;
        }
        Response::ReturnErrno(errno) => {
            debug_assert!(errno > 0, "errno is passed positive; negation happens here");
            resp.error = -errno;
            resp.val = 0;
            resp.flags = 0;
        }
        Response::Continue => {
            resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        }
    }
    // SAFETY: `resp` is a valid, correctly sized repr(C) buffer; the kernel
    // reads it during the call and retains nothing afterwards.
    let ret = unsafe { libc::ioctl(fd, SECCOMP_IOCTL_NOTIF_SEND as _, &mut resp) };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Check that a notification id still refers to a live, blocked task. Narrows
/// (cannot close) the RECV/SEND race; a `false` here or an `ENOENT` from
/// [`respond`] both mean "the caller is gone".
pub fn notification_id_valid(fd: RawFd, id: u64) -> bool {
    let mut id = id;
    // SAFETY: `id` is a valid, writable u64; the kernel only reads it.
    unsafe { libc::ioctl(fd, SECCOMP_IOCTL_NOTIF_ID_VALID as _, &mut id) == 0 }
}
