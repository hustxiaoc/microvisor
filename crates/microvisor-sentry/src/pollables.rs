//! The Stage 4 pollable-fd family: `pipe`/`pipe2`, `eventfd2`, `timerfd_*`,
//! `signalfd4`, `epoll_*`, plus the small descriptor-management syscalls
//! (`dup*`/`fcntl`/`chdir`/`getcwd`/`umask`/`ioctl`) and the unified
//! readiness helper all of them (and Stage 3's `poll`) share.
//!
//! The design rule: every fd kind answers two questions — "what do
//! `read`/`write` do" and "when is it ready" — and the answers live next to
//! each other. Readiness is *snapshot* based (compute, then sleep bounded by
//! a deadline, then recompute), the same discipline
//! `crate::sock::poll_common` established in Stage 3: no condition
//! variables, no background threads, and ~5 ms wake-ups so netstack timers
//! and lazy timerfds stay serviced.

use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use microvisor_abi::errno;
use microvisor_abi::poll::*;
use microvisor_abi::signal::{SigSet, sigdelset, sigismember};
use microvisor_netstack::NetStack;

use crate::child_mem;
use crate::fs::{
    EpollInterest, EpollState, EventFdState, Expiry, FdEntry, FdSlot, FdTable, MemFileState,
    SignalFdState, TimerFdState, PIPE_CAPACITY,
};
use crate::handlers::{errno_of, Kernel};
use crate::reactor::PendingSyscall;
use crate::seccomp::Response;
use crate::task::Task;
use crate::trace;

/// Deferred state for `poll(2)` and `ppoll(2)`.
///
/// The pollfd array is copied from the guest during dispatch so the reactor
/// never depends on the caller mutating it while blocked. Completion writes
/// only the `revents` fields back, matching Linux's syscall contract.
pub struct PendingPoll {
    pub(crate) task: Arc<Task>,
    pub(crate) fds_ptr: u64,
    pub(crate) fds: Vec<microvisor_abi::socket::PollFd>,
    pub(crate) deadline: Option<Instant>,
}

impl PendingPoll {
    /// Return the real task ID used to cancel this continuation after reap.
    pub fn tid(&self) -> i32 {
        self.task.real_tid
    }

    /// Check fd readiness, timeout, and signal interruption once.
    ///
    /// `None` leaves the seccomp notification parked. A returned response is
    /// signal-wrapped and ready for the reactor to send exactly once.
    pub fn poll(&self, kernel: &Kernel) -> Option<Response> {
        let mut fds = self.fds.clone();
        match kernel.poll_fds_snapshot(&self.task, &mut fds) {
            Err(response) => Some(crate::signal::deliver_on_answer(&self.task, response)),
            Ok(ready) if ready > 0 => {
                let bytes = microvisor_abi::socket::serialize_pollfds(&fds);
                let response = match child_mem::write(self.task.mem_pid(), self.fds_ptr, &bytes) {
                    Ok(()) => Response::ReturnValue(ready as i64),
                    Err(error) => Response::ReturnErrno(errno_of(&error)),
                };
                Some(crate::signal::deliver_on_answer(&self.task, response))
            }
            Ok(_) if crate::signal::deliverable_pending(&self.task) => Some(
                crate::signal::deliver_on_answer(&self.task, Response::ReturnErrno(errno::EINTR)),
            ),
            Ok(_) if deadline_expired(self.deadline) => {
                let bytes = microvisor_abi::socket::serialize_pollfds(&fds);
                let response = match child_mem::write(self.task.mem_pid(), self.fds_ptr, &bytes) {
                    Ok(()) => Response::ReturnValue(0),
                    Err(error) => Response::ReturnErrno(errno_of(&error)),
                };
                Some(crate::signal::deliver_on_answer(&self.task, response))
            }
            Ok(_) => None,
        }
    }
}

/// Deferred state for `epoll_wait(2)` and `epoll_pwait(2)`.
///
/// The epoll interest set remains in the process fd table. The continuation
/// stores only the output buffer, result cap, and deadline needed to repeat
/// nonblocking readiness snapshots in the reactor.
pub struct PendingEpollWait {
    task: Arc<Task>,
    epfd: i32,
    events_ptr: u64,
    maxevents: u64,
    deadline: Option<Instant>,
}

fn deadline_expired(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|deadline| Instant::now() >= deadline)
}

impl PendingEpollWait {
    /// Return the real task ID used to cancel this continuation after reap.
    pub fn tid(&self) -> i32 {
        self.task.real_tid
    }

    /// Check epoll readiness, timeout, and signal interruption once.
    ///
    /// Readiness wins over a concurrently pending signal, as it does in the
    /// poll-family path. `None` keeps the notification parked.
    pub fn poll(&self, kernel: &Kernel) -> Option<Response> {
        match epoll_snapshot(
            kernel,
            &self.task,
            self.epfd,
            self.events_ptr,
            self.maxevents,
        ) {
            Err(response) => Some(crate::signal::deliver_on_answer(&self.task, response)),
            Ok(Some(response)) => Some(crate::signal::deliver_on_answer(&self.task, response)),
            Ok(None) if crate::signal::deliverable_pending(&self.task) => Some(
                crate::signal::deliver_on_answer(&self.task, Response::ReturnErrno(errno::EINTR)),
            ),
            Ok(None) if deadline_expired(self.deadline) => Some(
                crate::signal::deliver_on_answer(&self.task, Response::ReturnValue(0)),
            ),
            Ok(None) => None,
        }
    }
}

/// How long a blocking read/write on a not-ready Sentry-side fd sleeps
/// between readiness rechecks.
const BLOCK_TICK: Duration = Duration::from_millis(5);

// Poll bits as u32 (values per `uapi/asm-generic/poll.h`, identical to the
// i16 constants in abi::socket used on the pollfd wire). Internal
// readiness math is u32; wire conversion happens at the boundaries.
const POLLIN: u32 = 0x001;
const POLLOUT: u32 = 0x004;
const POLLERR: u32 = 0x008;
const POLLHUP: u32 = 0x010;
const POLLNVAL: u32 = 0x020;

// ---------------------------------------------------------------------------
// The unified readiness helper
// ---------------------------------------------------------------------------

/// Compute the readiness of `fd` for the events in `events`, mirroring
/// `poll(2)` semantics: only requested bits are set, plus error bits.
///
/// This is the single place that knows every fd kind's readiness rule;
/// `poll_common` (Stage 3) and `epoll_wait` (Stage 4) are both thin loops
/// over this function, so poll and epoll can never disagree about a fd.
///
/// Stdio is the deliberate exception: its readiness comes from the host fds
/// the caller polls itself (Stage 3 design, kept), so this returns 0 for
/// stdio and the caller folds host results in.
pub fn fd_readiness(files: &FdTable, net: &mut Option<NetStack>, fd: i32, events: u32) -> u32 {
    if fd < 0 {
        return 0; // ignored per POSIX
    }
    let want_in = events & POLLIN != 0;
    let want_out = events & POLLOUT != 0;
    let mut revents = 0u32;
    match files.get(fd) {
        Some(FdEntry::Stdio { .. }) | Some(FdEntry::Tty { .. }) => {}
        Some(FdEntry::File { .. }) | Some(FdEntry::Dir { .. }) | Some(FdEntry::MemFile(_)) => {
            // Regular files, directories, and Sentry-synthesized files are
            // always ready (POSIX).
            if want_in {
                revents |= POLLIN;
            }
            if want_out {
                revents |= POLLOUT;
            }
        }
        Some(FdEntry::SynthDir { .. }) => {
            // Synthetic directories are always readable.
            if want_in {
                revents |= POLLIN;
            }
        }
        Some(FdEntry::TmpfsFile { .. }) | Some(FdEntry::TmpfsDir { .. }) => {
            // tmpfs files and directories are always ready.
            if want_in {
                revents |= POLLIN;
            }
            if want_out {
                revents |= POLLOUT;
            }
        }
        Some(FdEntry::NullDev { .. }) => {
            // /dev/null and /dev/zero never block in either direction.
            if want_in {
                revents |= POLLIN;
            }
            if want_out {
                revents |= POLLOUT;
            }
        }
        Some(FdEntry::Socket(s)) => {
            let Some(ns) = net.as_mut() else {
                return POLLNVAL;
            };
            let handle = s.handle;
            match s.kind {
                crate::fs::SockKind::Tcp => match s.state {
                    crate::fs::SockState::Listening => {
                        if ns.tcp_is_established(handle) && want_in {
                            revents |= POLLIN;
                        }
                    }
                    crate::fs::SockState::Connecting => match ns.tcp_connect_status(handle) {
                        Some(Ok(())) => {
                            if want_out {
                                revents |= POLLOUT;
                            }
                        }
                        Some(Err(_)) => revents |= POLLERR,
                        None => {}
                    },
                    _ => {
                        let (r, w) = ns.tcp_readiness(handle);
                        if r && want_in {
                            revents |= POLLIN;
                        }
                        if w && want_out {
                            revents |= POLLOUT;
                        }
                        if !r && !w {
                            revents |= POLLHUP & (events | POLLHUP);
                        }
                    }
                },
                crate::fs::SockKind::Udp => {
                    let (r, w) = ns.udp_readiness(handle);
                    if r && want_in {
                        revents |= POLLIN;
                    }
                    if w && want_out {
                        revents |= POLLOUT;
                    }
                }
            }
        }
        Some(FdEntry::PipeRead { inner }) => {
            let p = inner.queue.lock().unwrap();
            if !p.buf.is_empty() && want_in {
                revents |= POLLIN;
            }
            if !p.write_open {
                revents |= POLLHUP;
            }
        }
        Some(FdEntry::PipeWrite { inner }) => {
            let p = inner.queue.lock().unwrap();
            if !p.read_open {
                revents |= POLLERR; // no readers: writes fail with EPIPE
            } else if p.buf.len() < PIPE_CAPACITY && want_out {
                revents |= POLLOUT;
            }
        }
        Some(FdEntry::EventFd(state)) => {
            let e = state.lock().unwrap();
            if e.counter > 0 && want_in {
                revents |= POLLIN;
            }
            if e.counter < e.max && want_out {
                revents |= POLLOUT;
            }
        }
        Some(FdEntry::TimerFd(state)) => {
            let mut timer = state.lock().unwrap();
            timer.fire_due();
            if timer.expirations > 0 && want_in {
                revents |= POLLIN;
            }
            if want_out {
                revents |= POLLOUT; // always settable
            }
        }
        Some(FdEntry::SignalFd(_)) => {
            // Readiness depends on the process pending set, which needs the
            // signals mutex; callers use `signalfd_ready` (this reports the
            // not-ready case so a raw 0 means "maybe — check").
        }
        Some(FdEntry::EpollFd(_)) => revents |= POLLERR, // epoll-on-epoll: refused at ADD
        Some(FdEntry::RealFd { .. }) | None => revents = POLLNVAL,
    }
    revents
}

/// Readiness for a signalfd given its mask: ready iff the process has a
/// pending signal in the mask. Lock-order safe to call with the files lock
/// already held (signals is innermost). The mask comes from the caller so
/// the fd state lock isn't needed here either.
pub(crate) fn signalfd_mask_ready(t: &Task, mask: SigSet) -> bool {
    let signals = t.proc_.signals.lock().unwrap();
    signals.pending & mask != 0
}

// ---------------------------------------------------------------------------
// read/write for the Stage 4 kinds
// ---------------------------------------------------------------------------

/// `read` on a PipeRead/EventFd/TimerFd/SignalFd/MemFile fd (the caller has
/// already matched the kind and dropped the files lock).
pub fn read_fd(_k: &Kernel, t: &Task, fd: i32, buf: u64, count: u64) -> Response {
    let files = t.proc_.files.lock().unwrap();
    match files.get(fd) {
        Some(FdEntry::PipeRead { inner }) => {
            let inner = Arc::clone(inner);
            let nonblock = files.slot(fd).is_some_and(|s| s.status & O_NONBLOCK != 0);
            drop(files);
            loop {
                let mut p = inner.queue.lock().unwrap();
                if !p.buf.is_empty() {
                    let n = (count as usize).min(p.buf.len());
                    let chunk: Vec<u8> = p.buf.drain(..n).collect();
                    drop(p);
                    return match child_mem::write(t.mem_pid(), buf, &chunk) {
                        Ok(()) => Response::ReturnValue(n as i64),
                        Err(e) => Response::ReturnErrno(errno_of(&e)),
                    };
                }
                if !p.write_open {
                    return Response::ReturnValue(0); // EOF: all writers closed
                }
                drop(p);
                if nonblock {
                    return Response::ReturnErrno(errno::EAGAIN);
                }
                std::thread::sleep(BLOCK_TICK);
            }
        }
        Some(FdEntry::EventFd(state)) => {
            let state = Arc::clone(state);
            let nonblock = files.slot(fd).is_some_and(|s| s.status & O_NONBLOCK != 0);
            drop(files);
            loop {
                let mut e = state.lock().unwrap();
                if e.counter > 0 {
                    let value: u64 = if e.semaphore {
                        e.counter -= 1;
                        1
                    } else {
                        std::mem::take(&mut e.counter)
                    };
                    drop(e);
                    return match child_mem::write(t.mem_pid(), buf, &value.to_le_bytes()) {
                        Ok(()) => Response::ReturnValue(8),
                        Err(err) => Response::ReturnErrno(errno_of(&err)),
                    };
                }
                drop(e);
                if nonblock {
                    return Response::ReturnErrno(errno::EAGAIN);
                }
                std::thread::sleep(BLOCK_TICK);
            }
        }
        Some(FdEntry::TimerFd(state)) => {
            let state = Arc::clone(state);
            let nonblock = files.slot(fd).is_some_and(|s| s.status & O_NONBLOCK != 0);
            drop(files);
            loop {
                let mut timer = state.lock().unwrap();
                timer.fire_due();
                if timer.expirations > 0 {
                    let n = timer.expirations;
                    timer.expirations = 0;
                    drop(timer);
                    return match child_mem::write(t.mem_pid(), buf, &n.to_le_bytes()) {
                        Ok(()) => Response::ReturnValue(8),
                        Err(err) => Response::ReturnErrno(errno_of(&err)),
                    };
                }
                drop(timer);
                if nonblock {
                    return Response::ReturnErrno(errno::EAGAIN);
                }
                std::thread::sleep(BLOCK_TICK);
            }
        }
        Some(FdEntry::SignalFd(state)) => {
            if count < 128 {
                return Response::ReturnErrno(errno::EINVAL);
            }
            let state = Arc::clone(state);
            let nonblock = files.slot(fd).is_some_and(|s| s.status & O_NONBLOCK != 0);
            drop(files);
            loop {
                let mask = state.lock().unwrap().mask;
                let info = {
                    let mut signals = t.proc_.signals.lock().unwrap();
                    let hit = signals.pending & mask;
                    if hit == 0 {
                        None
                    } else {
                        let signo = hit.trailing_zeros() as i32 + 1;
                        signals.pending = sigdelset(signals.pending, signo);
                        let sender = signals
                            .pending_thread
                            .iter()
                            .find_map(|(&tid, &set)| sigismember(set, signo).then_some(tid));
                        // signalfd_siginfo has a different ABI from siginfo_t:
                        // ssi_pid starts at byte 12, with no aligned union.
                        let mut bytes = [0u8; 128];
                        bytes[..4].copy_from_slice(&(signo as u32).to_le_bytes());
                        bytes[12..16].copy_from_slice(&sender.unwrap_or(0).to_le_bytes());
                        Some(bytes)
                    }
                };
                if let Some(bytes) = info {
                    return match child_mem::write(t.mem_pid(), buf, &bytes) {
                        Ok(()) => Response::ReturnValue(128),
                        Err(e) => Response::ReturnErrno(errno_of(&e)),
                    };
                }
                if nonblock {
                    return Response::ReturnErrno(errno::EAGAIN);
                }
                std::thread::sleep(BLOCK_TICK);
            }
        }
        Some(FdEntry::MemFile(state)) => {
            let state = Arc::clone(state);
            drop(files);
            let mut st = state.lock().unwrap();
            if st.offset >= st.content.len() as u64 {
                return Response::ReturnValue(0); // EOF
            }
            let n = (count as usize).min(st.content.len() - st.offset as usize);
            let chunk = st.content[st.offset as usize..st.offset as usize + n].to_vec();
            st.offset += n as u64;
            drop(st);
            match child_mem::write(t.mem_pid(), buf, &chunk) {
                Ok(()) => Response::ReturnValue(n as i64),
                Err(e) => Response::ReturnErrno(errno_of(&e)),
            }
        }
        Some(FdEntry::NullDev { zero }) => {
            let zero = *zero;
            drop(files);
            if !zero {
                return Response::ReturnValue(0); // /dev/null: instant EOF
            }
            // /dev/zero: an endless run of zero bytes.
            let n = count.min(16 * 1024 * 1024) as usize;
            match child_mem::write(t.mem_pid(), buf, &vec![0u8; n]) {
                Ok(()) => Response::ReturnValue(n as i64),
                Err(e) => Response::ReturnErrno(errno_of(&e)),
            }
        }
        _ => Response::ReturnErrno(errno::EBADF),
    }
}

/// `write` on a PipeWrite/EventFd fd.
pub fn write_fd(_k: &Kernel, t: &Task, fd: i32, data: &[u8]) -> Response {
    let files = t.proc_.files.lock().unwrap();
    match files.get(fd) {
        Some(FdEntry::PipeWrite { inner }) => {
            let inner = Arc::clone(inner);
            let nonblock = files.slot(fd).is_some_and(|s| s.status & O_NONBLOCK != 0);
            drop(files);
            let mut written = 0usize;
            while written < data.len() {
                let mut p = inner.queue.lock().unwrap();
                if !p.read_open {
                    // SIGPIPE semantics: raise the real signal when the
                    // program keeps the default disposition (the kernel's
                    // default action terminates it); catchers/ignorers get
                    // plain EPIPE like Linux.
                    let disposition = {
                        let signals = t.proc_.signals.lock().unwrap();
                        signals.handler_of(microvisor_abi::signal::SIGPIPE)
                    };
                    if disposition == microvisor_abi::signal::SIG_DFL {
                        // SAFETY: kill on our own descendant task.
                        unsafe { libc::kill(t.real_tid, microvisor_abi::signal::SIGPIPE) };
                    }
                    return Response::ReturnErrno(errno::EPIPE);
                }
                let space = PIPE_CAPACITY - p.buf.len();
                if space > 0 {
                    let n = space.min(data.len() - written);
                    p.buf.extend(&data[written..written + n]);
                    written += n;
                    continue;
                }
                drop(p);
                if nonblock {
                    return if written > 0 {
                        Response::ReturnValue(written as i64)
                    } else {
                        Response::ReturnErrno(errno::EAGAIN)
                    };
                }
                std::thread::sleep(BLOCK_TICK);
            }
            Response::ReturnValue(written as i64)
        }
        Some(FdEntry::EventFd(state)) => {
            let state = Arc::clone(state);
            let nonblock = files.slot(fd).is_some_and(|s| s.status & O_NONBLOCK != 0);
            drop(files);
            if data.len() < 8 {
                return Response::ReturnErrno(errno::EINVAL);
            }
            let add = u64::from_le_bytes(data[0..8].try_into().unwrap());
            if add == u64::MAX {
                return Response::ReturnErrno(errno::EINVAL); // overflow by definition
            }
            loop {
                let mut e = state.lock().unwrap();
                if e.counter + add <= e.max {
                    e.counter += add;
                    return Response::ReturnValue(8);
                }
                drop(e);
                if nonblock {
                    return Response::ReturnErrno(errno::EAGAIN);
                }
                std::thread::sleep(BLOCK_TICK);
            }
        }
        Some(FdEntry::MemFile(state)) => {
            // memfd content is writable; /proc stubs are not (they get the
            // same EBADF the missing arm produced before Stage 5).
            let state = Arc::clone(state);
            let writable = state.lock().unwrap().writable;
            if !writable {
                return Response::ReturnErrno(errno::EBADF);
            }
            drop(files);
            let mut st = state.lock().unwrap();
            let start = st.offset as usize;
            let end = start + data.len();
            if end > st.content.len() {
                st.content.resize(end, 0);
            }
            st.content[start..end].copy_from_slice(data);
            st.offset = end as u64;
            Response::ReturnValue(data.len() as i64)
        }
        Some(FdEntry::NullDev { .. }) => {
            // Writes to /dev/null and /dev/zero vanish (the byte count is
            // still reported, per POSIX).
            Response::ReturnValue(data.len() as i64)
        }
        _ => Response::ReturnErrno(errno::EBADF),
    }
}

// ---------------------------------------------------------------------------
// pipe / dup / fcntl
// ---------------------------------------------------------------------------

/// `pipe(fds)` / `pipe2(fds, flags)` — `man 2 pipe2`. Both ends are
/// installed back to back; `O_CLOEXEC`/`O_NONBLOCK` are recorded in the
/// slots (the shared queue itself ignores them).
pub fn sys_pipe(_k: &Kernel, t: &Task, fds_ptr: u64, flags: i32) -> Response {
    let cloexec = (flags as u32) & O_CLOEXEC != 0;
    let status = (flags as u32) & O_NONBLOCK;
    if flags as u32 & !(O_CLOEXEC | O_NONBLOCK) != 0 {
        return Response::ReturnErrno(errno::EINVAL);
    }
    let (reader, writer) = crate::fs::PipeEnd::pair();
    let mut files = t.proc_.files.lock().unwrap();
    let r = files.install_slot(FdSlot {
        entry: FdEntry::PipeRead { inner: reader },
        cloexec,
        status,
    });
    let w = files.install_slot(FdSlot {
        entry: FdEntry::PipeWrite { inner: writer },
        cloexec,
        status,
    });
    drop(files);
    let bytes = [r.to_le_bytes(), w.to_le_bytes()].concat();
    match child_mem::write(t.mem_pid(), fds_ptr, &bytes) {
        Ok(()) => Response::ReturnValue(0),
        Err(e) => {
            let mut files = t.proc_.files.lock().unwrap();
            files.remove_slot(r);
            files.remove_slot(w);
            Response::ReturnErrno(errno_of(&e))
        }
    }
}

/// `dup`/`dup2`/`dup3` — copy a slot (the entry + descriptor flags; two
/// Linux fds naming one open description).
pub fn sys_dup(k: &Kernel, t: &Task, old: u64, new: Option<u64>, cloexec: bool) -> Response {
    // (see handlers.rs dispatch for the argument widths)
    let old = old as u32 as i32;
    let mut files = t.proc_.files.lock().unwrap();
    let Some(slot) = files.slot(old).cloned() else {
        return Response::ReturnErrno(errno::EBADF);
    };
    let Some(new) = new else {
        let fd = files.install_slot(slot);
        return Response::ReturnValue(i64::from(fd));
    };
    // dup2/dup3 semantics with an explicit target.
    let new = new as u32 as i32;
    if new == old {
        return if files.contains(new) {
            Response::ReturnValue(i64::from(new))
        } else {
            Response::ReturnErrno(errno::EBADF)
        };
    }
    if !(0..1_048_576).contains(&new) {
        return Response::ReturnErrno(errno::EBADF);
    }
    // Close the occupant first (dup2 silently replaces it).
    if let Some(victim) = files.remove_slot(new) {
        close_slot_side_effects(k, victim);
        files.remove_from_epoll_sets(new);
    }
    let mut slot = slot;
    slot.cloexec = cloexec;
    files.install_slot_at(new, slot);
    Response::ReturnValue(i64::from(new))
}

/// Release a slot overwritten by dup2(2) or removed by execve(2).
/// Sockets need an explicit FIN; reference-counted descriptions drop normally.
pub(crate) fn close_slot_side_effects(k: &Kernel, slot: FdSlot) {
    if let FdEntry::Socket(entry) = slot.entry {
        k.sock_destroy(entry);
    }
}

/// `fcntl(fd, cmd, arg)` — `man 2 fcntl`. The useful subset: descriptor
/// flags (`FD_CLOEXEC`), status flags (`O_APPEND`/`O_NONBLOCK`), and
/// duplication. Advisory locking reports "no locks" — a lock manager is
/// beyond Stage 4 (documented).
pub fn sys_fcntl(k: &Kernel, t: &Task, fd: u64, cmd: i32, arg: u64) -> Response {
    let _ = k;
    let fd = fd as u32 as i32;
    let mut files = t.proc_.files.lock().unwrap();
    match cmd {
        F_GETFD => match files.slot(fd) {
            Some(s) => Response::ReturnValue(i64::from(s.cloexec as i32 & FD_CLOEXEC)),
            None => Response::ReturnErrno(errno::EBADF),
        },
        F_SETFD => match files.slot_mut(fd) {
            Some(s) => {
                s.cloexec = arg as i32 & FD_CLOEXEC != 0;
                Response::ReturnValue(0)
            }
            None => Response::ReturnErrno(errno::EBADF),
        },
        F_GETFL => match files.slot(fd) {
            Some(s) => {
                if let FdEntry::Stdio { host_fd }
                | FdEntry::Tty { host_fd }
                | FdEntry::RealFd { fd: host_fd } = &s.entry
                {
                    // Inherited descriptors retain the host open
                    // description. In particular, F_GETFL must expose the
                    // access mode (`O_RDONLY`/`O_WRONLY`/`O_RDWR`), because
                    // runtimes such as libuv use it to decide whether a pipe
                    // is readable or writable.
                    //
                    // SAFETY: F_GETFL takes no third argument and `host_fd`
                    // names the host descriptor represented by this entry.
                    let flags = unsafe { libc::fcntl(*host_fd, libc::F_GETFL) };
                    if flags < 0 {
                        return Response::ReturnErrno(errno_of(&io::Error::last_os_error()));
                    }
                    return Response::ReturnValue(i64::from(flags));
                }
                let mut fl = s.status as i64;
                // Sockets keep nonblocking in the entry; fold it into the
                // reported flags so F_GETFL looks native.
                if let FdEntry::Socket(sock) = &s.entry
                    && sock.nonblocking
                {
                    fl |= O_NONBLOCK as i64;
                }
                Response::ReturnValue(fl)
            }
            None => Response::ReturnErrno(errno::EBADF),
        },
        F_SETFL => {
            let Ok(status) = u32::try_from(arg) else {
                return Response::ReturnErrno(errno::EINVAL);
            };
            match files.slot_mut(fd) {
                Some(s) => {
                    if let FdEntry::Stdio { host_fd }
                    | FdEntry::Tty { host_fd }
                    | FdEntry::RealFd { fd: host_fd } = &s.entry
                    {
                        // Linux F_SETFL changes the shared open description,
                        // so applying it to the represented host fd also
                        // updates every virtual duplicate of this entry.
                        //
                        // SAFETY: F_SETFL consumes the integer flag value;
                        // `host_fd` is the live host descriptor represented
                        // by the inherited entry.
                        let result =
                            unsafe { libc::fcntl(*host_fd, libc::F_SETFL, status as libc::c_int) };
                        if result < 0 {
                            return Response::ReturnErrno(errno_of(&io::Error::last_os_error()));
                        }
                    }
                    s.status = (s.status & !(O_APPEND | O_NONBLOCK)) | (status & (O_APPEND | O_NONBLOCK));
                    if let FdEntry::Socket(sock) = &mut s.entry {
                        sock.nonblocking = status & O_NONBLOCK != 0;
                    }
                    Response::ReturnValue(0)
                }
                None => Response::ReturnErrno(errno::EBADF),
            }
        }
        F_DUPFD | F_DUPFD_CLOEXEC => {
            let min = (arg as u32 as i32).max(0);
            let Some(slot) = files.slot(fd) else {
                return Response::ReturnErrno(errno::EBADF);
            };
            let Some(target) = files.first_free_at(min) else {
                return Response::ReturnErrno(errno::EMFILE);
            };
            let mut slot = slot.clone();
            slot.cloexec = cmd == F_DUPFD_CLOEXEC;
            files.install_slot_at(target, slot);
            Response::ReturnValue(i64::from(target))
        }
        F_GETLK => {
            // No lock manager: everything is unlocked. `struct flock`'s
            // l_type (i16 @0) = F_UNLCK.
            if arg == 0 {
                return Response::ReturnErrno(errno::EFAULT);
            }
            match child_mem::write(t.mem_pid(), arg, &1i16.to_le_bytes()) {
                Ok(()) => Response::ReturnValue(0),
                Err(e) => Response::ReturnErrno(errno_of(&e)),
            }
        }
        F_SETLK | F_SETLKW => Response::ReturnValue(0), // no-op success
        _ => {
            trace!("fcntl(fd={fd}, cmd={cmd}) -> EINVAL (unimplemented)");
            Response::ReturnErrno(errno::EINVAL)
        }
    }
}

// ---------------------------------------------------------------------------
// cwd / umask / ioctl
// ---------------------------------------------------------------------------

/// `chdir(path)` — validates the directory through the Gofer, then updates
/// the virtual cwd.
pub fn sys_chdir(k: &Kernel, t: &Task, path: u64) -> Response {
    let resolved = match k.resolve_path_pub(t, microvisor_abi::AT_FDCWD as u64, path) {
        Ok(r) => r,
        Err(e) => return Response::ReturnErrno(e),
    };
    let stat = k.gofer.lock().unwrap().getattr_path(&resolved, false);
    match stat {
        Ok(stat) if u32::from_le_bytes(stat[24..28].try_into().unwrap()) & libc::S_IFMT == libc::S_IFDIR => {
            t.proc_.files.lock().unwrap().set_cwd(resolved);
            Response::ReturnValue(0)
        }
        Ok(_) => Response::ReturnErrno(errno::ENOTDIR),
        Err(e) => Response::ReturnErrno(errno_of(&e)),
    }
}

/// `fchdir(fd)` — like `chdir`, starting from a dirfd.
pub fn sys_fchdir(k: &Kernel, t: &Task, fd: u64) -> Response {
    let fd = fd as u32 as i32;
    let files = t.proc_.files.lock().unwrap();
    let path = match files.get(fd) {
        Some(FdEntry::Dir { path, .. }) => path.clone(),
        Some(_) => return Response::ReturnErrno(errno::ENOTDIR),
        None => return Response::ReturnErrno(errno::EBADF),
    };
    drop(files);
    match k.gofer.lock().unwrap().getattr_path(&path, false) {
        Ok(_) => {
            t.proc_.files.lock().unwrap().set_cwd(path);
            Response::ReturnValue(0)
        }
        Err(e) => Response::ReturnErrno(errno_of(&e)),
    }
}

/// `getcwd(buf, size)` — synthesizes the absolute virtual cwd.
pub fn sys_getcwd(_k: &Kernel, t: &Task, buf: u64, size: u64) -> Response {
    let cwd = t.proc_.files.lock().unwrap().cwd().to_string();
    let abs = if cwd.is_empty() {
        "/".to_string()
    } else {
        format!("/{cwd}")
    };
    let bytes = abs.as_bytes();
    if bytes.len() + 1 > size as usize {
        return Response::ReturnErrno(errno::ERANGE);
    }
    let mut out = bytes.to_vec();
    out.push(0);
    match child_mem::write(t.mem_pid(), buf, &out) {
        Ok(()) => Response::ReturnValue(out.len() as i64),
        Err(e) => Response::ReturnErrno(errno_of(&e)),
    }
}

/// `umask(mask)` — swap the per-process mode mask, returning the old one.
pub fn sys_umask(t: &Task, mask: u64) -> Response {
    let mut um = t.proc_.umask.lock().unwrap();
    let old = *um;
    *um = mask as u32 & 0o777;
    Response::ReturnValue(i64::from(old))
}

// ---------------------------------------------------------------------------
// eventfd / timerfd / signalfd
// ---------------------------------------------------------------------------

/// `memfd_create(name, flags)` — an anonymous in-Sentry file (a writable
/// [`FdEntry::MemFile`]): reads/writes/truncate all work against the shared
/// content, so dup/fork see one file. `MFD_CLOEXEC` is the descriptor flag;
/// `MFD_ALLOW_SEALING` is accepted (F_ADD_SEALS itself is unimplemented and
/// fails EINVAL, like a memfd without the flag — close enough for glibc's
/// probes); `MFD_HUGETLB` is refused EINVAL (no hugetlb in the toy mm).
pub fn sys_memfd_create(_k: &Kernel, t: &Task, _name: u64, flags: i32) -> Response {
    // memfd_create flag values (linux/memfd.h): CLOEXEC=1, ALLOW_SEALING=2,
    // HUGETLB=4 (refused), NOEXEC_SEAL/EXEC (6.3+) are not accepted yet.
    const MFD_CLOEXEC: i32 = 0x0001;
    const MFD_ALLOW_SEALING: i32 = 0x0002;
    if flags & !(MFD_CLOEXEC | MFD_ALLOW_SEALING) != 0 {
        return Response::ReturnErrno(errno::EINVAL);
    }
    let state = MemFileState {
        content: Vec::new(),
        offset: 0,
        writable: true,
    };
    let entry = FdEntry::MemFile(Arc::new(Mutex::new(state)));
    let fd = t
        .proc_
        .files
        .lock()
        .unwrap()
        .install_flags(entry, flags & MFD_CLOEXEC != 0, 0);
    trace!("memfd_create -> fd {fd}");
    Response::ReturnValue(i64::from(fd))
}

/// `eventfd2(initval, flags)` — `man 2 eventfd`.
pub fn sys_eventfd2(_k: &Kernel, t: &Task, initval: u64, flags: i32) -> Response {    let state = Arc::new(Mutex::new(EventFdState {
        counter: initval,
        semaphore: flags & EFD_SEMAPHORE != 0,
        max: EFD_COUNTER_MAX,
    }));
    let cloexec = flags & EFD_CLOEXEC != 0;
    let status = (flags as u32) & O_NONBLOCK;
    let fd = t
        .proc_
        .files
        .lock()
        .unwrap()
        .install_flags(FdEntry::EventFd(state), cloexec, status);
    Response::ReturnValue(i64::from(fd))
}

/// `timerfd_create(clockid, flags)` — `man 2 timerfd`. The clock is
/// recorded; no timer is armed until `timerfd_settime`.
pub fn sys_timerfd_create(_k: &Kernel, t: &Task, clockid: i32, flags: i32) -> Response {
    if !matches!(
        clockid,
        CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_BOOTTIME | CLOCK_REALTIME_ALARM | CLOCK_BOOTTIME_ALARM
    ) {
        return Response::ReturnErrno(errno::EINVAL);
    }
    let state = Arc::new(Mutex::new(TimerFdState {
        clockid,
        interval: None,
        next: None,
        expirations: 0,
    }));
    let cloexec = flags & TFD_CLOEXEC != 0;
    let status = (flags as u32) & O_NONBLOCK;
    let fd = t
        .proc_
        .files
        .lock()
        .unwrap()
        .install_flags(FdEntry::TimerFd(state), cloexec, status);
    Response::ReturnValue(i64::from(fd))
}

/// `timerfd_settime(fd, flags, new, old)` — arms the timer.
/// `TFD_TIMER_ABSTIME` is accepted: the absolute value is converted to a
/// relative deadline against the matching clock's anchor (see
/// [`clock_anchor`]).
pub fn sys_timerfd_settime(
    _k: &Kernel,
    t: &Task,
    fd: u64,
    flags: i32,
    new_ptr: u64,
    old_ptr: u64,
) -> Response {
    let fd = fd as u32 as i32;
    let spec = match child_mem::read(t.mem_pid(), new_ptr, 32) {
        Ok(b) => match Itimerspec::from_bytes(&b) {
            Some(s) => s,
            None => return Response::ReturnErrno(errno::EINVAL),
        },
        Err(e) => return Response::ReturnErrno(errno_of(&e)),
    };
    if !(0..1_000_000_000).contains(&spec.interval_nsec)
        || !(0..1_000_000_000).contains(&spec.value_nsec)
        || spec.interval_sec < 0
        || spec.value_sec < 0
    {
        return Response::ReturnErrno(errno::EINVAL);
    }
    let files = t.proc_.files.lock().unwrap();
    let Some(FdEntry::TimerFd(state)) = files.get(fd) else {
        return Response::ReturnErrno(if files.contains(fd) { errno::EINVAL } else { errno::EBADF });
    };
    let state = Arc::clone(state);
    drop(files);

    let interval = (spec.interval_sec > 0 || spec.interval_nsec > 0)
        .then(|| Duration::new(spec.interval_sec as u64, spec.interval_nsec as u32));
    let clockid = state.lock().unwrap().clockid;
    let realtime = clockid == CLOCK_REALTIME || clockid == CLOCK_REALTIME_ALARM;
    let rel = Duration::new(spec.value_sec as u64, spec.value_nsec as u32);
    let deadline_from = |d: Duration| {
        if realtime {
            Expiry::Real(SystemTime::now() + d)
        } else {
            Expiry::Mono(Instant::now() + d)
        }
    };
    let next = if flags & TFD_TIMER_ABSTIME != 0 {
        let anchor = clock_anchor(clockid);
        if rel <= anchor {
            deadline_from(Duration::ZERO) // already expired
        } else {
            deadline_from(rel - anchor)
        }
    } else {
        deadline_from(rel)
    };

    let mut timer = state.lock().unwrap();
    if old_ptr != 0 {
        let remaining = match timer.next {
            Some(Expiry::Mono(at)) => at
                .checked_duration_since(Instant::now())
                .unwrap_or_default(),
            Some(Expiry::Real(at)) => at
                .duration_since(SystemTime::now())
                .unwrap_or_default(),
            None => Duration::ZERO,
        };
        let old = Itimerspec {
            interval_sec: timer.interval.map(|d| d.as_secs() as i64).unwrap_or(0),
            interval_nsec: timer.interval.map(|d| d.subsec_nanos() as i64).unwrap_or(0),
            value_sec: remaining.as_secs() as i64,
            value_nsec: remaining.subsec_nanos() as i64,
        };
        // SAFETY: Itimerspec is a plain 32-byte repr(C) struct.
        let bytes = unsafe { std::slice::from_raw_parts(&old as *const Itimerspec as *const u8, 32) };
        if let Err(e) = child_mem::write(t.mem_pid(), old_ptr, bytes) {
            return Response::ReturnErrno(errno_of(&e));
        }
    }
    timer.interval = interval;
    // it_value == {0,0} disarms (even with an interval set), per man timerfd_settime.
    timer.next = (spec.value_sec != 0 || spec.value_nsec != 0).then_some(next);
    timer.expirations = 0;
    Response::ReturnValue(0)
}

/// Clock anchor: seconds since boot for monotonic-family clocks, since the
/// epoch for realtime clocks — the value an absolute `itimerspec` is
/// measured against. `/proc/uptime` gives the monotonic anchor without any
/// syscall (reading it from the Sentry keeps both sides consistent enough
/// for a learning sandbox).
fn clock_anchor(clockid: i32) -> Duration {
    if clockid == CLOCK_REALTIME || clockid == CLOCK_REALTIME_ALARM {
        SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
    } else {
        let uptime = std::fs::read_to_string("/proc/uptime")
            .ok()
            .and_then(|s| s.split_whitespace().next().and_then(|v| v.parse::<f64>().ok()))
            .unwrap_or(0.0);
        Duration::from_secs_f64(uptime)
    }
}

/// `timerfd_gettime(fd, cur)` — reports the remaining time and interval.
pub fn sys_timerfd_gettime(_k: &Kernel, t: &Task, fd: u64, cur_ptr: u64) -> Response {
    let fd = fd as u32 as i32;
    let files = t.proc_.files.lock().unwrap();
    let Some(FdEntry::TimerFd(state)) = files.get(fd) else {
        return Response::ReturnErrno(if files.contains(fd) { errno::EINVAL } else { errno::EBADF });
    };
    let state = Arc::clone(state);
    drop(files);
    let mut timer = state.lock().unwrap();
    timer.fire_due();
    let remaining = match timer.next {
        Some(Expiry::Mono(at)) => at.checked_duration_since(Instant::now()).unwrap_or_default(),
        Some(Expiry::Real(at)) => at.duration_since(SystemTime::now()).unwrap_or_default(),
        None => Duration::ZERO,
    };
    let cur = Itimerspec {
        interval_sec: timer.interval.map(|d| d.as_secs() as i64).unwrap_or(0),
        interval_nsec: timer.interval.map(|d| d.subsec_nanos() as i64).unwrap_or(0),
        value_sec: remaining.as_secs() as i64,
        value_nsec: remaining.subsec_nanos() as i64,
    };
    // SAFETY: Itimerspec is a plain 32-byte repr(C) struct.
    let bytes = unsafe { std::slice::from_raw_parts(&cur as *const Itimerspec as *const u8, 32) };
    match child_mem::write(t.mem_pid(), cur_ptr, bytes) {
        Ok(()) => Response::ReturnValue(0),
        Err(e) => Response::ReturnErrno(errno_of(&e)),
    }
}

/// `signalfd4(fd, mask, flags)` — installs/replaces the mask on `fd` (-1
/// creates a new fd). Reads consume matching signals from the process
/// pending set, one 128-byte `signalfd_siginfo` per signal.
pub fn sys_signalfd4(t: &Task, fd: u64, mask_ptr: u64, sigsetsize: u64, flags: i32) -> Response {
    if sigsetsize != 8 || flags & !(SFD_CLOEXEC | O_NONBLOCK as i32) != 0 {
        return Response::ReturnErrno(errno::EINVAL);
    }
    let fd = fd as i32; // -1 means "create"
    let cloexec = flags & SFD_CLOEXEC != 0;
    let status = (flags as u32) & O_NONBLOCK;
    let mask = match child_mem::read(t.mem_pid(), mask_ptr, 8) {
        Ok(bytes) => u64::from_le_bytes(bytes.try_into().unwrap()),
        Err(error) => return Response::ReturnErrno(errno_of(&error)),
    };
    let mask = sigdelset(sigdelset(mask, libc::SIGKILL), libc::SIGSTOP);
    let mut files = t.proc_.files.lock().unwrap();
    if fd == -1 {
        let state = Arc::new(Mutex::new(SignalFdState { mask }));
        let new_fd = files.install_flags(FdEntry::SignalFd(state), cloexec, status);
        return Response::ReturnValue(i64::from(new_fd));
    }
    match files.get_mut(fd) {
        Some(FdEntry::SignalFd(state)) => {
            state.lock().unwrap().mask = mask;
            Response::ReturnValue(i64::from(fd))
        }
        Some(_) => Response::ReturnErrno(errno::EINVAL),
        None => Response::ReturnErrno(errno::EBADF),
    }
}

// ---------------------------------------------------------------------------
// epoll
// ---------------------------------------------------------------------------

/// `epoll_create1(flags)` — `man 2 epoll_create`.
pub fn sys_epoll_create1(_k: &Kernel, t: &Task, flags: i32) -> Response {
    let state = Arc::new(Mutex::new(EpollState::default()));
    let cloexec = flags & EPOLL_CLOEXEC != 0;
    let fd = t
        .proc_
        .files
        .lock()
        .unwrap()
        .install_flags(FdEntry::EpollFd(state), cloexec, 0);
    Response::ReturnValue(i64::from(fd))
}

/// `epoll_ctl(epfd, op, fd, event)` — add/modify/delete an interest.
pub fn sys_epoll_ctl(k: &Kernel, t: &Task, epfd: u64, op: i32, fd: u64, event_ptr: u64) -> Response {
    let _ = k;
    let epfd = epfd as u32 as i32;
    let fd = fd as u32 as i32;
    let files = t.proc_.files.lock().unwrap();
    let Some(FdEntry::EpollFd(state)) = files.get(epfd) else {
        return Response::ReturnErrno(if files.contains(epfd) { errno::EINVAL } else { errno::EBADF });
    };
    let state = Arc::clone(state);
    let target_ok = files.contains(fd);
    let target_is_epoll = matches!(files.get(fd), Some(FdEntry::EpollFd(_)));
    drop(files);
    if !target_ok && op != EPOLL_CTL_DEL {
        return Response::ReturnErrno(errno::EBADF);
    }
    if target_is_epoll {
        return Response::ReturnErrno(errno::EPERM);
    }
    let event = if event_ptr != 0 {
        match child_mem::read(t.mem_pid(), event_ptr, 12) {
            Ok(b) => match EpollEvent::from_bytes(&b) {
                Some(e) => Some(e),
                None => return Response::ReturnErrno(errno::EINVAL),
            },
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        }
    } else {
        None
    };
    let mut ep = state.lock().unwrap();
    match op {
        EPOLL_CTL_ADD => {
            if ep.interests.contains_key(&fd) {
                return Response::ReturnErrno(errno::EEXIST);
            }
            let Some(e) = event else {
                return Response::ReturnErrno(errno::EINVAL);
            };
            ep.interests.insert(
                fd,
                EpollInterest {
                    events: e.events,
                    data: e.data,
                    last_ready: 0,
                    armed: true,
                },
            );
            Response::ReturnValue(0)
        }
        EPOLL_CTL_MOD => {
            let Some(interest) = ep.interests.get_mut(&fd) else {
                return Response::ReturnErrno(errno::ENOENT);
            };
            let Some(e) = event else {
                return Response::ReturnErrno(errno::EINVAL);
            };
            interest.events = e.events;
            interest.data = e.data;
            interest.armed = true; // re-arm ONESHOT
            Response::ReturnValue(0)
        }
        EPOLL_CTL_DEL => {
            if ep.interests.remove(&fd).is_none() {
                return Response::ReturnErrno(errno::ENOENT);
            }
            Response::ReturnValue(0)
        }
        _ => Response::ReturnErrno(errno::EINVAL),
    }
}

/// `epoll_wait(epfd, events, maxevents, timeout)` — the readiness loop.
///
/// Level-triggered interests report while ready; `EPOLLET` interests report
/// only when readiness changes since the last report; `EPOLLONESHOT`
/// interests arm once and sleep until MOD. Error bits are always delivered.
pub fn sys_epoll_wait(
    k: &Kernel,
    t: Arc<Task>,
    epfd: u64,
    events_ptr: u64,
    maxevents: u64,
    timeout_ms: i32,
) -> Result<Response, PendingSyscall> {
    let epfd = epfd as u32 as i32;
    if maxevents == 0 || maxevents > 1024 {
        return Ok(Response::ReturnErrno(errno::EINVAL));
    }
    let deadline = if timeout_ms < 0 {
        None
    } else {
        Some(Instant::now() + Duration::from_millis(timeout_ms as u64))
    };
    match epoll_snapshot(k, &t, epfd, events_ptr, maxevents) {
        Err(response) => Ok(response),
        Ok(Some(response)) => Ok(response),
        Ok(None) if timeout_ms == 0 => Ok(Response::ReturnValue(0)),
        Ok(None) => Err(PendingSyscall::EpollWait(PendingEpollWait {
            task: t,
            epfd,
            events_ptr,
            maxevents,
            deadline,
        })),
    }
}

/// Compute one nonblocking `epoll_wait(2)` readiness snapshot.
///
/// `Ok(None)` means no interest is ready. The function updates edge-trigger
/// and one-shot bookkeeping exactly once for this snapshot and never sleeps,
/// so workers and the pending-syscall reactor can call it safely.
fn epoll_snapshot(
    k: &Kernel,
    t: &Task,
    epfd: i32,
    events_ptr: u64,
    maxevents: u64,
) -> Result<Option<Response>, Response> {
    let ready: Vec<EpollEvent> = {
        let files = t.proc_.files.lock().unwrap();
        let Some(FdEntry::EpollFd(state)) = files.get(epfd) else {
            return Err(Response::ReturnErrno(if files.contains(epfd) {
                errno::EINVAL
            } else {
                errno::EBADF
            }));
        };
        let mut ep = state.lock().unwrap();
        let mut net = k.net.lock().unwrap();
        let mut out = Vec::new();
        let fds: Vec<i32> = ep.interests.keys().copied().collect();
        let mut host_ready = Vec::new();
        let mut host_waits = Vec::new();
        for &fd in &fds {
            let Some(interest) = ep.interests.get(&fd) else {
                continue;
            };
            if !interest.armed {
                continue;
            }
            if let Some(FdEntry::Stdio { host_fd } | FdEntry::Tty { host_fd }) = files.get(fd) {
                host_ready.push(fd);
                host_waits.push(libc::pollfd {
                    fd: *host_fd,
                    events: (interest.events & !(EPOLLET | EPOLLONESHOT)) as libc::c_short,
                    revents: 0,
                });
            }
        }
        if !host_waits.is_empty() {
            // SAFETY: `host_waits` owns a valid contiguous pollfd array, and
            // the zero timeout makes this a nonblocking readiness snapshot.
            unsafe {
                libc::poll(
                    host_waits.as_mut_ptr(),
                    host_waits.len() as libc::nfds_t,
                    0,
                );
            }
        }
        for fd in fds {
            let Some(interest) = ep.interests.get_mut(&fd) else {
                continue;
            };
            if !interest.armed {
                continue;
            }
            let events = interest.events;
            let mut revents =
                fd_readiness(&files, &mut net, fd, events & !(EPOLLET | EPOLLONESHOT));
            if let Some(index) = host_ready.iter().position(|candidate| *candidate == fd) {
                let requested = events as libc::c_short;
                revents |= (host_waits[index].revents
                    & (requested
                        | POLLERR as libc::c_short
                        | POLLHUP as libc::c_short
                        | POLLNVAL as libc::c_short)) as u32;
            }
            if let Some(FdEntry::SignalFd(state)) = files.get(fd)
                && signalfd_mask_ready(t, state.lock().unwrap().mask)
            {
                revents |= POLLIN;
            }
            let always = revents & (POLLERR | POLLHUP);
            let report = if events & EPOLLET != 0 {
                revents & !interest.last_ready
            } else {
                revents
            };
            interest.last_ready = revents;
            let delivered = report | always;
            if delivered == 0 {
                continue;
            }
            if events & EPOLLONESHOT != 0 {
                interest.armed = false;
            }
            out.push(EpollEvent {
                events: delivered,
                data: interest.data,
            });
            if out.len() as u64 >= maxevents {
                break;
            }
        }
        out
    };
    if ready.is_empty() {
        return Ok(None);
    }
    let mut bytes = Vec::with_capacity(ready.len() * 12);
    for event in &ready {
        bytes.extend_from_slice(&event.to_bytes());
    }
    Ok(Some(match child_mem::write(t.mem_pid(), events_ptr, &bytes) {
        Ok(()) => Response::ReturnValue(ready.len() as i64),
        Err(error) => Response::ReturnErrno(errno_of(&error)),
    }))
}
