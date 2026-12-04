//! Virtual signal handling — Stage 4's signal table and delivery.
//!
//! ## The model
//!
//! Sandbox programs register dispositions and masks through the trapped
//! `rt_sigaction`/`rt_sigprocmask` family; the tables live in
//! [`crate::task::SignalState`] and the host kernel never sees them. This
//! mirrors gVisor's
//! [`pkg/sentry/kernel/signals`](https://github.com/google/gvisor/tree/master/pkg/sentry/kernel/signals),
//! with one seccomp-specific twist: delivery.
//!
//! ## Delivery (the notification return path)
//!
//! A signal becomes pending when a sandbox task calls `kill`/`tgkill` (or
//! `raise`, which is those two). The target, however, can only be observed
//! at one point: **while one of its syscalls is trapped**. So delivery rides
//! the answer: when any notification of task T is about to be answered and T
//! has an unblocked, handler-registered pending signal, the Sentry
//!
//! 1. removes the signal from the pending set,
//! 2. stages a signal payload (signo, handler, restorer, the mask to
//!    restore, a synthesized `siginfo`) into the shared staging region,
//! 3. sends the reserved `SIGUSR2`, and
//! 4. sends the original syscall answer (or `EINTR` for a syscall that
//!    would otherwise continue into the host kernel).
//!
//! Probe-verified kernel behavior (see the stage doc): the pending handled
//! signal runs our trampoline **instead of** the post-syscall code, with a
//! kernel-built ucontext. The trampoline replaces only the siginfo and
//! jumps to the guest handler; the kernel's restorer frame is kept intact.
//!
//! ## Default actions and the reserved signal
//!
//! Signals whose virtual disposition is a handler are delivered as above.
//! `SIG_IGN` drops the signal. `SIG_DFL` runs the *real* default: for
//! terminating signals the Sentry sends the real signal (the kernel's
//! default disposition terminates the task; the exit status is native).
//! The reserved `SIGUSR2` is never forwarded raw — a program-visible
//! `SIGUSR2` with default disposition is emulated by a real `SIGKILL` (the
//! exit status then reports KILLed instead of USR2ed — documented).
//!
//! Documented divergences: signals arrive only at syscall boundaries (a
//! task spinning in userspace never yields; native delivery would interrupt
//! it); RT signals coalesce instead of queueing; `SA_ONSTACK` and
//! `SA_RESTART` are not implemented.
//!
//! ## Temporary wait masks (Stage 24)
//!
//! `ppoll`/`pselect6`/`epoll_pwait`/`epoll_pwait2` install a temporary
//! per-thread mask for the duration of the wait, exactly like the kernel's
//! `set_user_sigmask`/`restore_user_sigmask` pair (`fs/select.c`).
//! [`parse_wait_sigmask`] owns the argument validation, [`WaitMaskSwap`]
//! owns the swap-and-restore lifecycle (immediate, deferred-to-delivery,
//! and `Drop` paths), and the poll-family reactor continuations call it —
//! their existing `deliverable_pending` checks then evaluate against the
//! temporary mask with no reactor changes. See
//! `docs/design/stage-24-signal-aware-waits.md`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use avisor_abi::errno;
use avisor_abi::signal::*;

use crate::child_mem;
use crate::exec::{SIGNAL_OFF, STAGING_BASE, StagingKind};
use crate::handlers::{Kernel, errno_of};
use crate::reactor::PendingSyscall;
use crate::seccomp::Response;
use crate::task::Task;
use crate::trace;

/// The sigset size the kernel ABI expects (64 signals / 8).
const SIGSET_SIZE: u64 = 8;

// ---------------------------------------------------------------------------
// The staging payload layout (in the signal page of the staging region)
// ---------------------------------------------------------------------------

const S_SIGNO: usize = 0;
const S_HANDLER: usize = 1;
const SIG_DATA: u64 = 16;

// ---------------------------------------------------------------------------
// kill / tkill / tgkill
// ---------------------------------------------------------------------------

/// `kill(pid, sig)` — `man 2 kill`. `sig == 0` is the existence probe.
/// Positive pid: one process. pid 0: the caller's process group. pid -1:
/// every sandbox task except the caller. pid < -1: the process group `|pid|`
/// after translating its virtual group leader to the backing host pgid.
pub fn sys_kill(k: &Kernel, t: &Task, pid: i32, sig: i32) -> Response {
    if !valid_signo(sig) {
        return Response::ReturnErrno(errno::EINVAL);
    }
    if pid > 0 {
        let target = k.tasks.lock().unwrap().get_virtual_process(pid);
        return match target {
            Some(target) => deliver_to(k, target.real_tid, sig, false),
            None => Response::ReturnErrno(errno::ESRCH),
        };
    }
    if pid == 0 || pid == -1 {
        let caller_pgid = (pid == 0).then(|| host_pgid(t.real_tid)).flatten();
        let tids: Vec<i32> = {
            let table = k.tasks.lock().unwrap();
            table
                .tids()
                .into_iter()
                .filter(|tid| {
                    if pid == 0 {
                        caller_pgid.is_some_and(|pgid| host_pgid(*tid) == Some(pgid))
                    } else {
                        *tid != t.real_tid
                    }
                })
                .collect()
        };
        let mut any = false;
        for tid in tids {
            if !matches!(
                deliver_to(k, tid, sig, false),
                Response::ReturnErrno(errno::ESRCH)
            ) {
                any = true;
            }
        }
        return if any || sig == 0 {
            Response::ReturnValue(0)
        } else {
            Response::ReturnErrno(errno::ESRCH)
        };
    }
    let virtual_pgid = -pid;
    let real_pgid = match k.tasks.lock().unwrap().real_process_id(virtual_pgid) {
        Some(pgid) => pgid,
        None => return Response::ReturnErrno(errno::ESRCH),
    };
    let tids: Vec<i32> = {
        let table = k.tasks.lock().unwrap();
        table
            .tids()
            .into_iter()
            .filter(|tid| host_pgid(*tid) == Some(real_pgid))
            .collect()
    };
    if tids.is_empty() {
        return Response::ReturnErrno(errno::ESRCH);
    }
    for tid in tids {
        let _ = deliver_to(k, tid, sig, false);
    }
    Response::ReturnValue(0)
}

/// `tkill(tid, sig)` — targeted at one thread.
pub fn sys_tkill(k: &Kernel, _t: &Task, tid: i32, sig: i32) -> Response {
    if !valid_signo(sig) {
        return Response::ReturnErrno(errno::EINVAL);
    }
    let target = k.tasks.lock().unwrap().get_virtual(tid);
    match target {
        Some(target) => deliver_to(k, target.real_tid, sig, true),
        None => Response::ReturnErrno(errno::ESRCH),
    }
}

/// `tgkill(tgid, tid, sig)` — tgid/tid must name a real thread group member.
pub fn sys_tgkill(k: &Kernel, _t: &Task, tgid: i32, tid: i32, sig: i32) -> Response {
    if !valid_signo(sig) {
        return Response::ReturnErrno(errno::EINVAL);
    }
    let target = k.tasks.lock().unwrap().get_virtual(tid);
    match target {
        Some(target) if target.virtual_tgid == tgid => deliver_to(k, target.real_tid, sig, true),
        _ => Response::ReturnErrno(errno::ESRCH),
    }
}

/// Shared tail of the kill family: validate, apply the disposition, record
/// the pending signal (handlers) or run the default action. `directed`
/// distinguishes `tkill`/`tgkill` (the pending bit is recorded for the
/// TARGET THREAD — a broadcast to N threads must deliver N times) from
/// process-directed `kill` (any unblocked thread may take it).
///
/// Linux defers BOTH handling and default actions for **blocked** signals:
/// they become pending until unblocked. So the blocked check comes first —
/// a blocked SIGTERM must not kill the task (the pollables fixture's
/// block-then-signalfd pattern depends on this). The mask is per-thread
/// (Stage 17): only the TARGET's own blocked set defers delivery.
fn deliver_to(k: &Kernel, tid: i32, sig: i32, directed: bool) -> Response {
    let target = match k.tasks.lock().unwrap().get(tid) {
        Some(target) => target,
        None => return Response::ReturnErrno(errno::ESRCH),
    };
    if sig == 0 {
        return Response::ReturnValue(0); // existence probe
    }
    let (handler, blocked) = {
        let signals = target.proc_.signals.lock().unwrap();
        (
            signals.handler_of(sig),
            sigismember(signals.mask_of(tid), sig),
        )
    };
    if blocked {
        let mut signals = target.proc_.signals.lock().unwrap();
        signals.add_pending(tid, sig, directed);
        return Response::ReturnValue(0);
    }
    match handler {
        h if h == SIG_IGN => Response::ReturnValue(0),
        SIG_DFL => default_action(&target, sig),
        _ => {
            // Handler registered: record pending; it fires on the target's
            // next trapped syscall (see deliver_on_answer).
            let mut signals = target.proc_.signals.lock().unwrap();
            signals.add_pending(tid, sig, directed);
            drop(signals);
            trace!("signal {sig} pending on tid {tid}");
            // Stage 17: kick the target out of any CONTINUE'd host wait
            // (futex, stdio read) so that "next trapped syscall" actually
            // happens — the real SIGWINCH runs the no-op kick handler whose
            // getpid traps, and the answer path delivers the signal. Native
            // semantics: a handled signal interrupts an interruptible wait.
            // A target with an in-flight notification must NOT be kicked:
            // its answer path delivers pending signals already, and a real
            // signal during a seccomp wait makes the guest syscall fail
            // with a spurious EINTR (sig_hand) or corrupts a staged
            // delivery (sigsuspend reactor).
            // SAFETY: tgkill on our own sandbox thread; the real SIGWINCH
            // disposition is our kick handler, which the guest cannot
            // replace (its rt_sigaction is virtual).
            if !k.awaiting_answer.lock().unwrap().contains(&tid) {
                unsafe {
                    libc::tgkill(target.real_tgid, target.real_tid, libc::SIGWINCH);
                }
            }
            Response::ReturnValue(0)
        }
    }
}

/// The real default action for a signal this process did not catch.
/// Terminating defaults are executed by really sending the signal: the
/// kernel applies the default disposition and the exit status is native.
fn default_action(target: &Task, sig: i32) -> Response {
    match sig {
        // Ignored-by-default signals.
        SIGCHLD | SIGURG | SIGWINCH | SIGCONT => Response::ReturnValue(0),
        SIGSTOP => {
            trace!("SIGSTOP default: not supported (the task would stop forever) -> ignored");
            Response::ReturnValue(0)
        }
        SIGUSR2 => {
            // The kernel-level SIGUSR2 handler belongs to the Sentry, so
            // "default" for this signal means terminate — and SIGKILL is
            // the only uncatchable real signal (documented divergence in the
            // reported exit status).
            // SAFETY: kill on our own descendant.
            unsafe { libc::kill(target.real_tid, SIGKILL) };
            Response::ReturnValue(0)
        }
        _ => {
            // SAFETY: kill on our own descendant; the kernel's default
            // disposition (terminate/core) matches the virtual one.
            unsafe { libc::kill(target.real_tid, sig) };
            Response::ReturnValue(0)
        }
    }
}

fn valid_signo(sig: i32) -> bool {
    (0..NSIG as i32).contains(&sig)
}

/// Best-effort real pgid lookup for process-group kills.
fn host_pgid(tid: i32) -> Option<i32> {
    let stat = std::fs::read_to_string(format!("/proc/{tid}/stat")).ok()?;
    let tail = stat.rsplit(')').next()?;
    let mut fields = tail.split_whitespace();
    let _state = fields.next()?;
    let _ppid = fields.next()?;
    fields.next()?.parse().ok()
}

// ---------------------------------------------------------------------------
// rt_sigaction / rt_sigprocmask / rt_sigpending / sigaltstack / sigsuspend
// ---------------------------------------------------------------------------

/// `rt_sigaction(signo, act, oldact, sigsetsize)` — `man 2 rt_sigaction`.
pub fn sys_rt_sigaction(
    k: &Kernel,
    t: &Task,
    signo: u64,
    act: u64,
    oldact: u64,
    sigsetsize: u64,
) -> Response {
    let _ = k;
    if sigsetsize != SIGSET_SIZE {
        return Response::ReturnErrno(errno::EINVAL);
    }
    let signo = signo as i32;
    if !(1..NSIG as i32).contains(&signo) || signo == SIGKILL || signo == SIGSTOP {
        return Response::ReturnErrno(errno::EINVAL);
    }
    let new = if act != 0 {
        match child_mem::read(t.mem_pid(), act, 32) {
            Ok(b) => SigAction {
                handler: u64::from_le_bytes(b[0..8].try_into().unwrap()),
                flags: u64::from_le_bytes(b[8..16].try_into().unwrap()),
                restorer: u64::from_le_bytes(b[16..24].try_into().unwrap()),
                mask: u64::from_le_bytes(b[24..32].try_into().unwrap()),
            },
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        }
    } else {
        SigAction::default()
    };
    let mut signals = t.proc_.signals.lock().unwrap();
    if oldact != 0 {
        let old = signals.actions[signo as usize - 1];
        // SAFETY: SigAction is a plain 32-byte repr(C) struct.
        let bytes =
            unsafe { std::slice::from_raw_parts(&old as *const SigAction as *const u8, 32) };
        if let Err(e) = child_mem::write(t.mem_pid(), oldact, bytes) {
            return Response::ReturnErrno(errno_of(&e));
        }
    }
    if act != 0 {
        signals.actions[signo as usize - 1] = new;
    }
    Response::ReturnValue(0)
}

/// `rt_sigprocmask(how, set, oldset, sigsetsize)` — `man 2 rt_sigprocmask`.
pub fn sys_rt_sigprocmask(
    k: &Kernel,
    t: &Task,
    how: u64,
    set: u64,
    oldset: u64,
    sigsetsize: u64,
) -> Response {
    let _ = k;
    if sigsetsize != SIGSET_SIZE {
        return Response::ReturnErrno(errno::EINVAL);
    }
    if how > SIG_SETMASK as u64 {
        return Response::ReturnErrno(errno::EINVAL);
    }
    let new_set = if set != 0 {
        match child_mem::read(t.mem_pid(), set, 8) {
            Ok(b) => u64::from_le_bytes(b[0..8].try_into().unwrap()),
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        }
    } else {
        0
    };
    let mut signals = t.proc_.signals.lock().unwrap();
    if oldset != 0
        && let Err(e) = child_mem::write(
            t.mem_pid(),
            oldset,
            &signals.mask_of(t.real_tid).to_le_bytes(),
        )
    {
        return Response::ReturnErrno(errno_of(&e));
    }
    if set != 0 {
        let sanitized = sigdelset(sigdelset(new_set, SIGKILL), SIGSTOP);
        let cur = signals.mask_of(t.real_tid);
        let next = match how as i32 {
            SIG_BLOCK => cur | sanitized,
            SIG_UNBLOCK => cur & !sanitized,
            SIG_SETMASK => sanitized,
            _ => unreachable!(),
        };
        signals.set_mask(t.real_tid, next);
    }
    Response::ReturnValue(0)
}

/// `rt_sigpending(set)` — pending signals blocked for this process/thread.
pub fn sys_rt_sigpending(k: &Kernel, t: &Task, set: u64, sigsetsize: u64) -> Response {
    let _ = k;
    if sigsetsize != SIGSET_SIZE || set == 0 {
        return Response::ReturnErrno(errno::EINVAL);
    }
    let signals = t.proc_.signals.lock().unwrap();
    let blocked_pending = signals.pending_for(t.real_tid) & signals.mask_of(t.real_tid);
    drop(signals);
    match child_mem::write(t.mem_pid(), set, &blocked_pending.to_le_bytes()) {
        Ok(()) => Response::ReturnValue(0),
        Err(e) => Response::ReturnErrno(errno_of(&e)),
    }
}

/// Deferred state for `rt_sigtimedwait(2)`.
///
/// The requested set is sampled against process- and thread-directed
/// pending signals. A finite deadline is expressed in host monotonic time
/// because Linux interprets this syscall's timeout as a relative duration.
pub struct PendingSignalWait {
    task: Arc<Task>,
    wait_set: SigSet,
    info_ptr: u64,
    deadline: Option<Instant>,
}

impl PendingSignalWait {
    /// Return the real task ID used to cancel this continuation after reap.
    pub fn tid(&self) -> i32 {
        self.task.real_tid
    }

    /// Return the finite timeout deadline, or `None` for an indefinite wait.
    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// Consume a matching pending signal, observe timeout, or remain parked.
    ///
    /// A nonmatching deliverable signal interrupts the wait through the
    /// normal handler-delivery path, matching `rt_sigtimedwait(2)`'s
    /// `EINTR` behavior.
    pub async fn poll(&self) -> Option<Response> {
        if let Some(response) = consume_waited_signal(&self.task, self.wait_set, self.info_ptr) {
            return Some(response);
        }
        if deliverable_pending(&self.task) {
            return Some(
                deliver_on_answer(&self.task, Response::ReturnErrno(errno::EINTR)).await,
            );
        }
        if self.deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Some(Response::ReturnErrno(errno::EAGAIN));
        }
        None
    }
}

/// `rt_sigtimedwait(set, info, timeout, sigsetsize)` — synchronously consume
/// one pending signal selected by `set`, optionally waiting for a relative
/// timeout. Returns the signal number, `EAGAIN` on timeout, `EINTR` for an
/// unrelated handled signal, and Linux-compatible argument errors.
pub fn sys_rt_sigtimedwait(
    t: Arc<Task>,
    set_ptr: u64,
    info_ptr: u64,
    timeout_ptr: u64,
    sigsetsize: u64,
) -> Result<Response, PendingSyscall> {
    if sigsetsize != SIGSET_SIZE {
        return Ok(Response::ReturnErrno(errno::EINVAL));
    }
    let bytes = match child_mem::read(t.mem_pid(), set_ptr, SIGSET_SIZE) {
        Ok(bytes) => bytes,
        Err(error) => return Ok(Response::ReturnErrno(errno_of(&error))),
    };
    let wait_set = sigdelset(
        sigdelset(
            u64::from_le_bytes(bytes[..8].try_into().unwrap()),
            SIGKILL,
        ),
        SIGSTOP,
    );
    let timeout = if timeout_ptr == 0 {
        None
    } else {
        let bytes = match child_mem::read(t.mem_pid(), timeout_ptr, 16) {
            Ok(bytes) => bytes,
            Err(error) => return Ok(Response::ReturnErrno(errno_of(&error))),
        };
        let seconds = i64::from_le_bytes(bytes[..8].try_into().unwrap());
        let nanoseconds = i64::from_le_bytes(bytes[8..16].try_into().unwrap());
        if seconds < 0 || !(0..1_000_000_000).contains(&nanoseconds) {
            return Ok(Response::ReturnErrno(errno::EINVAL));
        }
        let duration = Duration::new(seconds as u64, nanoseconds as u32);
        match Instant::now().checked_add(duration) {
            Some(deadline) => Some(deadline),
            None => return Ok(Response::ReturnErrno(errno::EINVAL)),
        }
    };
    let pending = PendingSignalWait {
        task: t,
        wait_set,
        info_ptr,
        deadline: timeout,
    };
    if let Some(response) = consume_waited_signal(&pending.task, wait_set, info_ptr) {
        return Ok(response);
    }
    if timeout.is_some_and(|deadline| deadline <= Instant::now()) {
        return Ok(Response::ReturnErrno(errno::EAGAIN));
    }
    Err(PendingSyscall::SignalWait(pending))
}

/// Consume the lowest-numbered pending signal selected by `wait_set`.
///
/// The optional `siginfo_t` is copied before clearing the pending bit so an
/// `EFAULT` leaves the signal available for a later successful wait.
fn consume_waited_signal(t: &Task, wait_set: SigSet, info_ptr: u64) -> Option<Response> {
    let mut signals = t.proc_.signals.lock().unwrap();
    let matching = signals.pending_for(t.real_tid) & wait_set;
    if matching == 0 {
        return None;
    }
    let signo = matching.trailing_zeros() as i32 + 1;
    if info_ptr != 0 {
        let timer_info = signals
            .pending_thread
            .get(&t.real_tid)
            .is_some_and(|set| sigismember(*set, signo))
            .then(|| signals.pending_timer_info.get(&(t.real_tid, signo)))
            .flatten()
            .or_else(|| signals.pending_timer_info.get(&(0, signo)));
        let user_info;
        let bytes = if let Some(info) = timer_info {
            info.as_slice()
        } else {
            user_info = SigInfo::user(signo, 0, 0);
            // SAFETY: `SigInfo` is the 128-byte x86-64 Linux siginfo ABI record.
            unsafe {
                std::slice::from_raw_parts(
                    &user_info as *const SigInfo as *const u8,
                    std::mem::size_of::<SigInfo>(),
                )
            }
        };
        if let Err(error) = child_mem::write(t.mem_pid(), info_ptr, bytes) {
            return Some(Response::ReturnErrno(errno_of(&error)));
        }
    }
    if signals
        .pending_thread
        .get(&t.real_tid)
        .is_some_and(|set| sigismember(*set, signo))
    {
        signals.pending_timer_info.remove(&(t.real_tid, signo));
    } else {
        signals.pending_timer_info.remove(&(0, signo));
    }
    signals.clear_pending(t.real_tid, signo);
    Some(Response::ReturnValue(signo as i64))
}

/// `sigaltstack(ss, old_ss)` — `man 2 sigaltstack`. The values are stored
/// for queries; the trampoline currently uses the kernel's normal stack.
pub fn sys_sigaltstack(k: &Kernel, t: &Task, ss: u64, old_ss: u64) -> Response {
    let _ = k;
    if old_ss != 0 {
        let signals = t.proc_.signals.lock().unwrap();
        let (sp, size, disabled) = match signals.altstack {
            Some((sp, size, _)) => (sp, size, 0i32),
            None => (0u64, 0u64, 2i32), // SS_DISABLE
        };
        drop(signals);
        let mut out = Vec::with_capacity(24);
        out.extend_from_slice(&sp.to_le_bytes());
        out.extend_from_slice(&disabled.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // x86-64 padding before ss_size
        out.extend_from_slice(&size.to_le_bytes());
        if let Err(e) = child_mem::write(t.mem_pid(), old_ss, &out) {
            return Response::ReturnErrno(errno_of(&e));
        }
    }
    if ss != 0 {
        let b = match child_mem::read(t.mem_pid(), ss, 24) {
            Ok(b) => b,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        let sp = u64::from_le_bytes(b[0..8].try_into().unwrap());
        let flags = i32::from_le_bytes(b[8..12].try_into().unwrap());
        let size = u64::from_le_bytes(b[16..24].try_into().unwrap());
        const SS_DISABLE: i32 = 2;
        const MINSIGSTKSZ: u64 = 512; // kernel floor; glibc wants more, programs pass it
        if flags & SS_DISABLE == 0 && size < MINSIGSTKSZ {
            return Response::ReturnErrno(errno::ENOMEM);
        }
        let mut signals = t.proc_.signals.lock().unwrap();
        signals.altstack = (flags & SS_DISABLE == 0).then_some((sp, size, flags));
    }
    Response::ReturnValue(0)
}

// ---------------------------------------------------------------------------
// Temporary wait masks (ppoll / pselect6 / epoll_pwait / epoll_pwait2)
// ---------------------------------------------------------------------------

/// The raw `sigmask`/`sigsetsize` argument pair of the p*-wait syscalls
/// (`ppoll`, `epoll_pwait`, `epoll_pwait2`; `pselect6` unmarshals its
/// `{ ss, ss_len }` pair into the same shape first).
#[derive(Clone, Copy)]
pub struct SigmaskArg {
    /// Guest pointer to the 8-byte sigset; 0 means "no swap" (and then the
    /// size is never examined — native-verified on kernel 5.15).
    pub ptr: u64,
    /// The `sigsetsize` argument; must be 8 when `ptr` is non-NULL.
    pub size: u64,
}

/// Parse and validate the `sigmask`/`sigsetsize` argument pair shared by
/// the p*-wait syscalls, mirroring the kernel's `set_user_sigmask`
/// (`fs/select.c`).
///
/// Returns `Ok(None)` when no swap is requested (a NULL mask — the kernel
/// ignores `sigsetsize` entirely in that case, native-verified on 5.15),
/// `Ok(Some(mask))` with SIGKILL/SIGSTOP stripped (they can never be
/// blocked), or the errno the syscall must fail with: `EINVAL` for a wrong
/// `sigsetsize`, `EFAULT` for an unreadable mask pointer. Validation runs
/// even when the wait would complete immediately, because the kernel
/// performs it before waiting. `pselect6` callers first unmarshal its
/// `{ sigset_t *ss, size_t ss_len }` pair and pass the two words here.
pub fn parse_wait_sigmask(t: &Task, arg: SigmaskArg) -> Result<Option<SigSet>, i32> {
    if arg.ptr == 0 {
        return Ok(None);
    }
    if arg.size != SIGSET_SIZE {
        return Err(errno::EINVAL);
    }
    let bytes = child_mem::read(t.mem_pid(), arg.ptr, SIGSET_SIZE).map_err(|e| errno_of(&e))?;
    let mask = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
    Ok(Some(sigdelset(sigdelset(mask, SIGKILL), SIGSTOP)))
}

/// A temporary signal-mask swap for one wait syscall (Stage 24).
///
/// Installed at dispatch, before the first readiness snapshot, so the swap
/// is atomic with the wait from the guest's point of view (the kernel's
/// `set_user_sigmask`). The guard then guarantees the original mask comes
/// back on every exit path, mirroring `restore_user_sigmask`:
///
/// - readiness, timeout, and error completions call [`Self::restore`]
///   before the answer is built, so the dispatch wrapper's
///   [`deliver_on_answer`] evaluates signal deliverability under the
///   *original* mask (readiness beats a signal the original mask blocks);
/// - signal interruption goes through [`Self::interrupt`], which defers the
///   restore past the delivery: the kernel pre-loads the handler frame's
///   `uc_sigmask` with the pre-wait mask (`TIF_RESTORE_SIGMASK`), so the
///   delivery *decision* and the handler itself run under the *temporary*
///   mask, and the original mask comes back only when the handler's
///   `rt_sigreturn` executes — the dispatch hook
///   [`restore_mask_at_sigreturn`] applies it there;
/// - every other destruction (reactor cancellation, task death, shutdown,
///   registration failure) restores through [`Drop`].
pub struct WaitMaskSwap {
    task: Arc<Task>,
    old_mask: SigSet,
    armed: AtomicBool,
}

impl WaitMaskSwap {
    /// Install `new_mask` as the task's blocked set, returning the guard
    /// that restores the previous mask.
    pub fn install(task: Arc<Task>, new_mask: SigSet) -> Self {
        let old_mask = {
            let mut signals = task.proc_.signals.lock().unwrap();
            let old = signals.mask_of(task.real_tid);
            signals.set_mask(task.real_tid, new_mask);
            old
        };
        Self {
            task,
            old_mask,
            armed: AtomicBool::new(true),
        }
    }

    /// Restore the pre-wait mask immediately (readiness, timeout, and error
    /// exits). Idempotent: only the first call has an effect.
    pub fn restore(&self) {
        if !self.armed.swap(false, Ordering::AcqRel) {
            return;
        }
        let mut signals = self.task.proc_.signals.lock().unwrap();
        signals.set_mask(self.task.real_tid, self.old_mask);
        signals.suspend_restore.remove(&self.task.real_tid);
        signals.sigreturn_restore.remove(&self.task.real_tid);
    }

    /// Break the wait with `EINTR`, deferring the mask restore to the
    /// waking handler's `rt_sigreturn` (the kernel's
    /// `set_restore_sigmask`/`uc_sigmask` protocol): the delivery *decision*
    /// and the handler itself run under the temporary mask, and the
    /// original mask returns with the handler frame.
    ///
    /// Returns `Some(response)` when a handler was staged (the guard is
    /// disarmed — `deliver_on_answer` moved the restore to the sigreturn
    /// stack). Returns `None` when no handler was staged — the deliverable
    /// signal was consumed concurrently (a signalfd read racing the reactor
    /// sweep) or carries no handler — so the caller un-records the slot and
    /// keeps waiting under the temporary mask rather than returning a
    /// spurious `EINTR` with no staged handler.
    pub async fn interrupt(&self) -> Option<Response> {
        {
            let mut signals = self.task.proc_.signals.lock().unwrap();
            signals.suspend_restore.insert(self.task.real_tid, self.old_mask);
        }
        let response = deliver_on_answer(&self.task, Response::ReturnErrno(errno::EINTR)).await;
        let delivered = {
            let mut signals = self.task.proc_.signals.lock().unwrap();
            signals.suspend_restore.remove(&self.task.real_tid).is_none()
        };
        if delivered {
            // Delivery consumed the handshake slot and pushed the restore
            // onto the sigreturn stack; Drop must not repeat it.
            self.armed.store(false, Ordering::Release);
            Some(response)
        } else {
            None
        }
    }
}

impl Drop for WaitMaskSwap {
    fn drop(&mut self) {
        // Registration failure, invalid notification, task cancellation,
        // and reactor shutdown all destroy the continuation without
        // delivery; none may leave the thread's mask suspended.
        self.restore();
    }
}

/// Deferred state for an `rt_sigsuspend(2)` wait.
///
/// The temporary mask is owned by the shared [`WaitMaskSwap`] guard:
/// successful delivery transfers restoration to [`deliver_on_answer`]
/// through the guard's `interrupt`; every non-delivery destruction path
/// restores the old mask through the guard's `Drop`.
pub struct PendingSignalSuspend {
    task: Arc<Task>,
    swap: WaitMaskSwap,
}

impl PendingSignalSuspend {
    /// Return the real task ID used to cancel this continuation after reap.
    pub fn tid(&self) -> i32 {
        self.task.real_tid
    }

    /// Check for a zombified child and for signals unblocked by the temporary
    /// suspension mask.
    pub async fn poll(&self, _kernel: &Kernel) -> Option<Response> {
        synthesize_pending_sigchld(&self.task);
        if !deliverable_pending(&self.task) {
            return None;
        }
        self.swap.interrupt().await
    }
}

/// `rt_sigsuspend(mask, sigsetsize)` — `man 2 rt_sigsuspend`. Atomically
/// install the temporary mask and transfer the wait to the Stage 14 reactor.
pub async fn sys_rt_sigsuspend(
    k: &Kernel,
    t: Arc<Task>,
    mask_ptr: u64,
    sigsetsize: u64,
) -> Result<Response, PendingSyscall> {
    if sigsetsize != SIGSET_SIZE {
        return Ok(Response::ReturnErrno(errno::EINVAL));
    }
    let new_mask = match child_mem::read(t.mem_pid(), mask_ptr, 8) {
        Ok(b) => u64::from_le_bytes(b[0..8].try_into().unwrap()) & !(u64::MAX << (NSIG - 1)),
        Err(e) => return Ok(Response::ReturnErrno(errno_of(&e))),
    };
    let swap = WaitMaskSwap::install(Arc::clone(&t), new_mask);
    let pending = PendingSignalSuspend { task: t, swap };
    if let Some(response) = pending.poll(k).await {
        Ok(response)
    } else {
        Err(PendingSyscall::SignalSuspend(pending))
    }
}

/// Record virtual SIGCHLD when the host kernel exposes a zombie child.
fn synthesize_pending_sigchld(t: &Task) {
    // Sandbox children are real kernel children, but their parent's signal
    // disposition is virtual. Observing the zombie list recreates the point
    // at which native Linux would wake sigsuspend for SIGCHLD.
    if has_zombie_child(t.real_tid) {
        let mut signals = t.proc_.signals.lock().unwrap();
        if signals.handler_of(SIGCHLD) > SIG_DFL {
            signals.pending = sigaddset(signals.pending, SIGCHLD);
        }
    }
}

/// Does `tid` have a child in zombie state? Reads the kernel's
/// `/proc/<tid>/task/<tid>/children` list (CONFIG_PROC_CHILDREN, standard
/// on desktop/server kernels) and checks each child's state field. Any
/// error (task gone, children file absent) means "no".
fn has_zombie_child(tid: i32) -> bool {
    let Ok(children) = std::fs::read_to_string(format!("/proc/{tid}/task/{tid}/children")) else {
        return false;
    };
    children.split_whitespace().any(|pid| {
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|stat| stat.rsplit(')').next().map(str::to_owned))
            .and_then(|tail| tail.split_whitespace().next().map(str::to_owned))
            .is_some_and(|state| state == "Z")
    })
}

// ---------------------------------------------------------------------------
// Delivery on the answer path
// ---------------------------------------------------------------------------

/// Does the task have a signal that would deliver right now (pending and
/// unblocked)? Shared by the pending-syscall reactor (`crate::reactor`),
/// which must notice interrupts while a deferred notification is parked,
/// and by `deliver_on_answer` below.
pub fn deliverable_pending(t: &Task) -> bool {
    let signals = t.proc_.signals.lock().unwrap();
    signals.pending_for(t.real_tid) & !signals.mask_of(t.real_tid) != 0
}

/// Wrap the computed answer: if the task has a deliverable pending signal,
/// stage it and raise the reserved SIGUSR2. Preserve completed emulated
/// results so a successful `kill(2)` or `rt_sigprocmask(2)` does not fail.
///
/// Async since Stage 21 because staging may have to wait for the shared
/// staging gate (`exec::reserve_staging`); callers in the pending-syscall
/// reactor await it like any other delivery.
pub async fn deliver_on_answer(t: &Task, response: Response) -> Response {
    // Never hijack: trampoline syscalls (exec in flight) — the staged exec
    // owns the answer.
    if t.trampoline_steps.load(Ordering::Relaxed) > 0 {
        return response;
    }
    let (signo, action) = {
        let signals = t.proc_.signals.lock().unwrap();
        let deliverable = signals.pending_for(t.real_tid) & !signals.mask_of(t.real_tid);
        if deliverable == 0 {
            return response;
        }
        let signo = deliverable.trailing_zeros() as i32 + 1;
        (signo, signals.actions[signo as usize - 1])
    };
    if action.handler <= SIG_IGN {
        let mut signals = t.proc_.signals.lock().unwrap();
        signals.clear_pending(t.real_tid, signo);
        drop(signals);
        if action.handler == SIG_DFL {
            default_action(t, signo);
        }
        return response;
    }
    // A masked wait (sigsuspend or the Stage 24 p*-wait family) that woke
    // for this delivery defers its mask restore past the handler: move the
    // handshake entry onto the thread's sigreturn stack. The handler then
    // runs under the *temporary* mask — the kernel's exact
    // `TIF_RESTORE_SIGMASK`/`uc_sigmask` behavior — and
    // `restore_mask_at_sigreturn` reinstalls the old mask when the handler
    // returns. A stack (not a slot) because nested handlers restore in LIFO
    // order, like kernel frames.
    {
        let mut signals = t.proc_.signals.lock().unwrap();
        if let Some(old) = signals.suspend_restore.remove(&t.real_tid) {
            signals.sigreturn_restore.entry(t.real_tid).or_default().push(old);
        }
    }
    crate::exec::reserve_staging(t.real_tgid).await;
    // SA_RESETHAND: reset to SIG_DFL after delivery (one-shot).
    if action.flags & SA_RESETHAND != 0 {
        let mut signals = t.proc_.signals.lock().unwrap();
        signals.actions[signo as usize - 1] = SigAction::default();
    }
    stage_signal(t, signo, &action);
    crate::exec::publish_staging(StagingKind::Signal);
    // SAFETY: target IDs are from the notification's tracked sandbox task.
    let sent = unsafe { libc::syscall(libc::SYS_tgkill, t.real_tgid, t.real_tid, SIGUSR2) };
    if sent != 0 {
        crate::exec::release_staging();
        return response;
    }
    trace!(
        "signal {signo} routed to handler {:#x} in tid {}",
        action.handler, t.real_tid
    );
    match response {
        Response::Continue => Response::ReturnErrno(errno::EINTR),
        completed => completed,
    }
}

/// Apply a masked wait's deferred mask restore at `rt_sigreturn(2)`.
///
/// The kernel pre-loads a woken wait's handler frame with the pre-wait mask
/// in `uc_sigmask` (`sigmask_to_save()` under `TIF_RESTORE_SIGMASK`), so the
/// handler runs under the *temporary* mask and the original mask comes back
/// only when the handler's `rt_sigreturn` executes. Avisor's `rt_sigreturn`
/// is CONTINUEd — the host kernel owns the real frame — so the virtual half
/// of that contract lands here: the dispatch path calls this before
/// continuing, and it pops the thread's deferred restore stack (LIFO, one
/// entry per nested masked-wait delivery).
pub fn restore_mask_at_sigreturn(t: &Task) {
    let mut signals = t.proc_.signals.lock().unwrap();
    let old = signals
        .sigreturn_restore
        .get_mut(&t.real_tid)
        .and_then(Vec::pop);
    if let Some(old) = old {
        signals.set_mask(t.real_tid, old);
    }
    if signals
        .sigreturn_restore
        .get(&t.real_tid)
        .is_some_and(Vec::is_empty)
    {
        signals.sigreturn_restore.remove(&t.real_tid);
    }
}

/// Write the signal payload into the signal page of the staging region.
fn stage_signal(t: &Task, signo: i32, action: &SigAction) {
    {
        let mut signals = t.proc_.signals.lock().unwrap();
        signals.clear_pending(t.real_tid, signo);
    }
    let info = SigInfo::user(signo, t.virtual_tgid, 0);

    // SAFETY: the signal page is mapped (installed at spawn); the siginfo
    // slot is within the page.
    unsafe {
        let base = (STAGING_BASE + SIGNAL_OFF) as *mut u64;
        base.add(S_SIGNO).write(signo as u64);
        base.add(S_HANDLER).write(action.handler);
        let info_ptr = (STAGING_BASE + SIGNAL_OFF + SIG_DATA) as *mut SigInfo;
        std::ptr::write(info_ptr, info);
    }
}

// ---------------------------------------------------------------------------
// The trampoline half: runs inside the target task
// ---------------------------------------------------------------------------

/// The signal-delivery half of the trampoline (the SIGUSR2 handler inside
/// the target task). Replaces siginfo in the kernel-built frame and jumps into the
/// program's handler. Never returns.
///
/// # Safety
/// `info` and `uctx` point into the live native x86-64 `rt_sigframe` from this
/// SIGUSR2 delivery; the signal payload must have been published for this task.
pub(crate) unsafe fn trampoline_deliver(
    info: *mut libc::siginfo_t,
    uctx: *mut libc::ucontext_t,
) -> ! {
    let base = (STAGING_BASE + SIGNAL_OFF) as *const u64;
    // SAFETY: staged by deliver_on_answer moments before the SIGUSR2.
    let (signo, handler) = unsafe { (*base.add(S_SIGNO) as i64, *base.add(S_HANDLER)) };
    // Native x86-64 has one pretcode word immediately before uc. Use the
    // kernel's info pointer rather than deriving it from glibc's larger
    // ucontext_t (see arch/x86/include/asm/sigframe.h in Linux).
    let frame = uctx.addr() - size_of::<u64>();
    // SAFETY: the staged SigInfo and the kernel's native siginfo slot are
    // disjoint and each holds exactly one Linux siginfo record.
    unsafe {
        // The siginfo the program's handler receives.
        std::ptr::copy_nonoverlapping(
            (STAGING_BASE + SIGNAL_OFF + SIG_DATA) as *const u8,
            info.cast::<u8>(),
            size_of::<SigInfo>(),
        );
    }
    crate::exec::release_staging();

    // Enter the program's handler like the kernel enters any handler:
    // rsp = frame base (its `ret` pops pretcode = the Sentry's restorer
    // stub, whose rt_sigreturn restores this frame), rdi/rsi/rdx = the
    // three SA_SIGINFO arguments. Explicit register operands let the
    // compiler load every value into its FINAL register before the asm —
    // with in(reg) operands a sequential `mov` template can clobber its
    // own sources under an unlucky (legal) allocation, which is exactly
    // the "jmp signo instead of handler" bug this avoids.
    // SAFETY: the frame is a valid rt_sigframe by kernel construction; all
    // five registers are scratch (we never return).
    unsafe {
        std::arch::asm!(
            "mov rsp, r10",
            "jmp rax",
            in("r10") frame,
            in("rdi") signo,
            in("rsi") info,
            in("rdx") uctx,
            in("rax") handler,
            options(noreturn),
        )
    }
}
