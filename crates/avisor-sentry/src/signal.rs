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

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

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

/// Deferred state for an `rt_sigsuspend(2)` wait.
///
/// The temporary mask remains installed while seccomp keeps the guest task
/// blocked. Successful delivery transfers restoration to
/// [`deliver_on_answer`]; every non-delivery destruction path restores the
/// old mask in [`Drop`].
pub struct PendingSignalSuspend {
    task: Arc<Task>,
    old_mask: SigSet,
    cleanup_armed: AtomicBool,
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
        {
            let mut signals = self.task.proc_.signals.lock().unwrap();
            signals.suspend_restore = Some((self.task.real_tid, self.old_mask));
        }
        let response = deliver_on_answer(&self.task, Response::ReturnErrno(errno::EINTR)).await;
        let delivered = {
            let mut signals = self.task.proc_.signals.lock().unwrap();
            if signals.suspend_restore.is_none() {
                true
            } else {
                // A concurrent signalfd read can consume the selected signal
                // between the readiness check and delivery. Keep waiting
                // under the temporary mask rather than returning a spurious
                // EINTR with no staged handler.
                signals.suspend_restore = None;
                false
            }
        };
        if delivered {
            // Delivery consumed `suspend_restore` and restored the old mask.
            // Disarming prevents Drop from repeating that transition.
            self.cleanup_armed.store(false, Ordering::Release);
            Some(response)
        } else {
            None
        }
    }
}

impl Drop for PendingSignalSuspend {
    fn drop(&mut self) {
        if !self.cleanup_armed.swap(false, Ordering::AcqRel) {
            return;
        }
        // Registration failure, invalid notification, task cancellation, and
        // reactor shutdown all destroy the continuation without delivery.
        // None may leave the thread's mask suspended.
        let mut signals = self.task.proc_.signals.lock().unwrap();
        signals.set_mask(self.task.real_tid, self.old_mask);
        if signals.suspend_restore == Some((self.task.real_tid, self.old_mask)) {
            signals.suspend_restore = None;
        }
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
    let old_mask = {
        let mut signals = t.proc_.signals.lock().unwrap();
        let old = signals.mask_of(t.real_tid);
        signals.set_mask(t.real_tid, new_mask);
        old
    };
    let pending = PendingSignalSuspend {
        task: t,
        old_mask,
        cleanup_armed: AtomicBool::new(true),
    };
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
    if t.proc_.exec_steps.load(Ordering::Relaxed) > 0 {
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
    // A sigsuspend that woke for this delivery gets its old mask back now
    // (POSIX: the restore happens after the handler runs — and the handler
    // runs entirely inside the staged frame, so "at delivery" is the only
    // hook we get).
    {
        let mut signals = t.proc_.signals.lock().unwrap();
        if let Some((tid, old)) = signals.suspend_restore
            && tid == t.real_tid
        {
            signals.suspend_restore = None;
            signals.set_mask(tid, old);
        }
    }
    if action.handler <= SIG_IGN {
        let mut signals = t.proc_.signals.lock().unwrap();
        signals.clear_pending(t.real_tid, signo);
        drop(signals);
        if action.handler == SIG_DFL {
            default_action(t, signo);
        }
        return response;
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
