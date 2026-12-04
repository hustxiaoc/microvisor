//! Sentry-owned virtual PID namespace lifecycle translation.
//!
//! Avisor normally intercepts syscalls with seccomp user notification. Linux
//! cannot both execute a notification with `SECCOMP_USER_NOTIF_FLAG_CONTINUE`
//! and let the Sentry replace its return value, however. That is fatal for a
//! virtual PID namespace: real `clone(2)` must create the address space, but
//! its parent must receive the Sentry's virtual child PID; `wait4(2)` has the
//! same return-value problem.
//!
//! gVisor avoids this because its platform owns task creation
//! ([`pkg/sentry/kernel/pid_namespace.go`](https://github.com/google/gvisor/blob/master/pkg/sentry/kernel/pid_namespace.go)).
//! Avisor keeps seccomp notification as its interception mechanism and uses
//! ptrace only for this demonstrably necessary edge: the seccomp filter emits
//! `SECCOMP_RET_TRACE` for the clone/wait/process-group family. This module
//! translates PID-bearing arguments at the seccomp event stop and results at
//! the following syscall-exit stop. No ordinary file, network, memory, time,
//! or signal syscall enters ptrace.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::Arc;

use avisor_abi::errno;
use avisor_abi::syscall::{
    SYS_CLONE, SYS_CLONE3, SYS_FORK, SYS_GETPGID, SYS_GETPGRP, SYS_GETSID, SYS_SETPGID, SYS_SETSID,
    SYS_VFORK, SYS_WAIT4, SYS_WAITID,
};

use crate::child_mem;
use crate::handlers::Kernel;
use crate::process;
use crate::task::{
    CLONE_NEWCGROUP, CLONE_NEWIPC, CLONE_NEWNET, CLONE_NEWNS, CLONE_NEWPID, CLONE_NEWUSER,
    CLONE_NEWUTS, CLONE_THREAD, CLONE_VFORK, CLONE_VM,
};
use crate::trace;

/// `PTRACE_EVENT_SECCOMP` stop code (`status >> 16`).
const PTRACE_EVENT_SECCOMP: i32 = 7;
/// `PTRACE_EVENT_EXIT` stop code (`status >> 16`).
const PTRACE_EVENT_EXIT: i32 = 6;
/// Wait status signal used for syscall-entry/exit stops under TRACESYSGOOD.
const SYSCALL_STOP: i32 = libc::SIGTRAP | 0x80;
/// Size of Linux's first published `struct clone_args` ABI.
///
/// See `CLONE_ARGS_SIZE_VER0` in `linux/sched.h` and `clone3(2)`.
const CLONE_ARGS_SIZE_VER0: u64 = 64;
/// `CLONE_PIDFD`: asks the kernel to expose a host pidfd through `pidfd`.
const CLONE_PIDFD: u64 = 0x0000_1000;
/// `CLONE_NEWPID`: creates a host PID namespace, which Avisor forbids.
const CLONE_NEWPID_U64: u64 = 0x2000_0000;
/// `CLONE_CLEAR_SIGHAND`: clone3-only flag outside the legacy 32-bit mask.
const CLONE_CLEAR_SIGHAND: u64 = 0x1_0000_0000;
/// `CLONE_INTO_CGROUP`: clone3-only host cgroup placement.
const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;

/// Translation action retained from a lifecycle syscall's seccomp event
/// until its syscall-exit stop.
enum ExitAction {
    Clone {
        virtual_child: i32,
        thread: bool,
        translate_result: bool,
        clone3_restore: Option<Clone3Restore>,
    },
    PidResult,
    Wait4,
    WaitId {
        info: u64,
    },
    Error(i32),
    Plain,
}

/// Original `clone3` flags temporarily replaced while the tracee is stopped.
///
/// A guest vfork must execute as a host fork because Avisor's exec trampoline
/// never performs the real `execve(2)` that would release a host vfork parent.
/// The parent-owned argument block is restored at syscall exit so the
/// supervisor does not leave an observable mutation in guest memory.
#[derive(Clone, Copy)]
struct Clone3Restore {
    address: u64,
    flags: u64,
}

/// Narrow ptrace state for PID-lifecycle calls.
pub struct LifecycleTracer {
    kernel: Arc<Kernel>,
    exits: BTreeMap<i32, ExitAction>,
    traced_children: BTreeSet<i32>,
    /// Blocking exact-child waits held until ptrace relinquishes that child.
    deferred_waiters: BTreeMap<i32, i32>,
}

impl LifecycleTracer {
    /// Build a tracer around the Sentry kernel model.
    pub fn new(kernel: Arc<Kernel>) -> Self {
        Self {
            kernel,
            exits: BTreeMap::new(),
            traced_children: BTreeSet::new(),
            deferred_waiters: BTreeMap::new(),
        }
    }

    /// Configure a stopped initial tracee and resume it.
    ///
    /// # Errors
    /// Returns the host ptrace error when the kernel refuses tracing.
    /// Consume one `waitpid(__WALL|WNOHANG)` status.
    ///
    /// Returns `true` when this was a ptrace stop and the caller must not
    /// treat it as a process exit.
    pub fn handle_stop(&mut self, tid: i32, status: i32) -> io::Result<bool> {
        if !libc::WIFSTOPPED(status) {
            return Ok(false);
        }
        let signal = libc::WSTOPSIG(status);
        let event = status >> 16;
        if event == PTRACE_EVENT_SECCOMP {
            self.on_seccomp(tid)?;
            return Ok(true);
        }
        if event == PTRACE_EVENT_EXIT {
            // The tracee's real parent cannot complete an exact wait while
            // ptrace owns this exit. Continue to the final tracer status;
            // `release_exited_tracee` then resumes only waiters for this pid.
            self.exits.remove(&tid);
            ptrace(libc::PTRACE_CONT, tid, 0, 0)?;
            return Ok(true);
        }
        if signal == SYSCALL_STOP {
            self.on_syscall_exit(tid)?;
            return Ok(true);
        }
        if matches!(
            event,
            libc::PTRACE_EVENT_CLONE | libc::PTRACE_EVENT_FORK | libc::PTRACE_EVENT_VFORK
        ) {
            let child = event_message(tid)? as i32;
            self.traced_children.insert(child);
            // The new tracee is born stopped and inherits options. Resume
            // both sides; its first trapped syscall will instantiate its
            // reserved TaskTable snapshot.
            let _ = ptrace(libc::PTRACE_CONT, child, 0, 0);
            // The parent was resumed with PTRACE_SYSCALL at the seccomp
            // stop. Preserve that mode through this intermediate clone
            // event so the following syscall-exit stop can replace the
            // host child PID with the reserved virtual PID.
            ptrace(libc::PTRACE_SYSCALL, tid, 0, 0)?;
            return Ok(true);
        }
        if matches!(signal, libc::SIGSEGV | libc::SIGBUS | libc::SIGILL) {
            // Lifecycle tracing already receives fatal signal-delivery stops.
            // Record the kernel-provided fault address and instruction state
            // before forwarding the signal unchanged. This is observational:
            // unlike a debugger, Avisor neither suppresses the signal nor
            // modifies registers, but the trace gives compatibility work the
            // same first diagnostic that native core dumps provide.
            trace_fatal_signal(tid, signal);
        }
        // Suppress the synthetic initial SIGSTOP for auto-attached children;
        // forward real guest signals unchanged.
        let forwarded = if signal == libc::SIGSTOP || signal == libc::SIGTRAP {
            0
        } else {
            signal
        };
        ptrace(libc::PTRACE_CONT, tid, 0, forwarded as usize)?;
        Ok(true)
    }

    /// Release one traced descendant after its final ptrace status.
    ///
    /// Returns `true` when `tid` belonged to ptrace rather than directly to
    /// the supervisor. Exact-child guest waits deferred at their seccomp stop
    /// are resumed only after this release, avoiding a premature `ECHILD`.
    pub fn release_exited_tracee(&mut self, tid: i32) -> bool {
        if !self.traced_children.remove(&tid) {
            return false;
        }
        self.exits.remove(&tid);
        self.resume_deferred_waiters(tid);
        true
    }

    fn on_seccomp(&mut self, tid: i32) -> io::Result<()> {
        let mut regs = get_regs(tid)?;
        let syscall = regs.orig_rax as i32;
        let task = self.kernel.tasks.lock().unwrap().get_or_instantiate(tid);
        let prepared = match self.prepare_syscall(syscall, &task, &mut regs) {
            Ok(prepared) => prepared,
            Err(error) => {
                let errno = error.raw_os_error().unwrap_or(errno::EINVAL);
                // Make the host execute an invalid syscall instead of a
                // PID-bearing operation whose argument could not be
                // translated. The exit stop below replaces ENOSYS with the
                // Linux-compatible namespace error selected above.
                regs.orig_rax = u64::MAX;
                PreparedSyscall {
                    action: ExitAction::Error(errno),
                    defer: None,
                }
            }
        };
        set_regs(tid, &regs)?;
        self.exits.insert(tid, prepared.action);
        if let Some(target) = prepared.defer {
            // Keep only exact-child waits stopped here. Broad/group waits
            // enter the kernel immediately because another eligible child
            // may already be a zombie even while one tracee remains owned.
            self.deferred_waiters.insert(tid, target);
            Ok(())
        } else {
            ptrace(libc::PTRACE_SYSCALL, tid, 0, 0)
        }
    }

    fn prepare_syscall(
        &self,
        syscall: i32,
        task: &crate::task::Task,
        regs: &mut libc::user_regs_struct,
    ) -> io::Result<PreparedSyscall> {
        let mut defer = None;
        let action = match syscall {
            SYS_CLONE | SYS_CLONE3 | SYS_FORK | SYS_VFORK => {
                let mut flags = match syscall {
                    SYS_CLONE => regs.rdi as i32,
                    SYS_CLONE3 => clone3_flags(task, regs.rdi, regs.rsi)?,
                    SYS_VFORK => CLONE_VFORK | CLONE_VM,
                    _ => 0,
                };
                let namespace_flags = CLONE_NEWNS
                    | CLONE_NEWCGROUP
                    | CLONE_NEWUTS
                    | CLONE_NEWIPC
                    | CLONE_NEWUSER
                    | CLONE_NEWPID
                    | CLONE_NEWNET;
                if flags & namespace_flags != 0 {
                    return Err(io::Error::from_raw_os_error(errno::EPERM));
                }
                let mut clone3_restore = None;
                if flags & CLONE_VFORK != 0 {
                    // Linux vfork suspends the parent until a real exec or
                    // exit. Avisor replaces exec in-process, so preserving
                    // host vfork semantics resumes the parent only after the
                    // child exits and can corrupt libc's vfork return path.
                    // Run an ordinary host fork instead. Guest-visible PID,
                    // wait, and exec behavior remains managed by the Sentry.
                    flags &= !(CLONE_VFORK | CLONE_VM);
                    match syscall {
                        SYS_VFORK => regs.orig_rax = SYS_FORK as u64,
                        SYS_CLONE => regs.rdi = flags as u32 as u64,
                        SYS_CLONE3 => {
                            clone3_restore = Some(Clone3Restore {
                                address: regs.rdi,
                                flags: clone3_flags_raw(task, regs.rdi)?,
                            });
                            child_mem::write(
                                task.mem_pid(),
                                regs.rdi,
                                &(flags as u64).to_le_bytes(),
                            )?;
                        }
                        _ => {}
                    }
                    trace!(
                        "pidns {} tid={}: executing guest vfork as host fork",
                        process::clone_name(syscall),
                        task.real_tid
                    );
                }
                let virtual_child = process::reserve_clone(&self.kernel, task, flags);
                ExitAction::Clone {
                    virtual_child,
                    thread: flags & CLONE_THREAD != 0,
                    translate_result: !task.internal.load(std::sync::atomic::Ordering::Acquire),
                    clone3_restore,
                }
            }
            SYS_WAIT4 => {
                if task.internal.load(std::sync::atomic::Ordering::Acquire) {
                    return Ok(PreparedSyscall {
                        action: ExitAction::Plain,
                        defer: None,
                    });
                }
                let virtual_selector = regs.rdi as u32 as i32;
                translate_wait_selector(&self.kernel, &mut regs.rdi)?;
                let real_selector = regs.rdi as u32 as i32;
                if virtual_selector > 0
                    && regs.rdx as i32 & libc::WNOHANG == 0
                    && self.traced_children.contains(&real_selector)
                {
                    defer = Some(real_selector);
                }
                trace!(
                    "pidns wait4 tid={}: selector virtual={} real={} defer={defer:?}",
                    task.real_tid, virtual_selector, real_selector
                );
                ExitAction::Wait4
            }
            SYS_WAITID => {
                translate_waitid_selector(&self.kernel, regs.rdi as i32, &mut regs.rsi)?;
                let which = regs.rdi as i32;
                let real_selector = regs.rsi as i32;
                // P_PID is the only exact selector. P_ALL and P_PGID must
                // enter Linux immediately for the same reason as wait4(-1).
                if which == 1
                    && regs.r10 as i32 & libc::WNOHANG == 0
                    && self.traced_children.contains(&real_selector)
                {
                    defer = Some(real_selector);
                }
                ExitAction::WaitId { info: regs.rdx }
            }
            SYS_GETPGID | SYS_GETSID => {
                translate_optional_process(&self.kernel, task, &mut regs.rdi)?;
                ExitAction::PidResult
            }
            SYS_SETPGID => {
                translate_optional_process(&self.kernel, task, &mut regs.rdi)?;
                translate_optional_process(&self.kernel, task, &mut regs.rsi)?;
                ExitAction::Plain
            }
            SYS_GETPGRP | SYS_SETSID => ExitAction::PidResult,
            _ => ExitAction::Plain,
        };
        Ok(PreparedSyscall { action, defer })
    }

    /// Resume exact-child waiters whose ptrace-owned target has exited.
    fn resume_deferred_waiters(&mut self, exited: i32) {
        let waiters: Vec<i32> = self
            .deferred_waiters
            .iter()
            .filter(|(_, target)| **target == exited)
            .map(|(waiter, _)| *waiter)
            .collect();
        for waiter in waiters {
            self.deferred_waiters.remove(&waiter);
            if let Err(error) = ptrace(libc::PTRACE_SYSCALL, waiter, 0, 0) {
                trace!("pidns failed to resume deferred waiter {waiter}: {error}");
                self.exits.remove(&waiter);
            }
        }
    }

    fn on_syscall_exit(&mut self, tid: i32) -> io::Result<()> {
        let action = self.exits.remove(&tid).unwrap_or(ExitAction::Plain);
        let mut regs = get_regs(tid)?;
        let host_result = regs.rax as i64;
        if let ExitAction::Clone {
            clone3_restore: Some(restore),
            ..
        } = action
        {
            let task = task_for(&self.kernel, tid)?;
            child_mem::write(
                task.mem_pid(),
                restore.address,
                &restore.flags.to_le_bytes(),
            )?;
            if host_result > 0 {
                // Clearing CLONE_VM gives the child an independent copy of
                // clone_args containing our temporary flags. Restore that
                // copy before either side resumes so successful clone3 has
                // no guest-visible argument mutation.
                child_mem::write(
                    host_result as i32,
                    restore.address,
                    &restore.flags.to_le_bytes(),
                )?;
            }
        }
        match action {
            ExitAction::Error(errno) => {
                regs.rax = (-i64::from(errno)) as u64;
                set_regs(tid, &regs)?;
            }
            action if host_result >= 0 => {
                match action {
                    ExitAction::Clone {
                        virtual_child,
                        thread,
                        translate_result,
                        ..
                    } if host_result > 0 => {
                        if !thread {
                            self.kernel
                                .tasks
                                .lock()
                                .unwrap()
                                .bind_process_id(virtual_child, host_result as i32);
                        }
                        if translate_result {
                            regs.rax = virtual_child as u64;
                        }
                    }
                    ExitAction::PidResult if host_result > 0 => {
                        regs.rax = self
                            .kernel
                            .tasks
                            .lock()
                            .unwrap()
                            .virtual_process_id(host_result as i32)
                            .unwrap_or(0) as u64;
                    }
                    ExitAction::Wait4 if host_result > 0 => {
                        if let Some(virtual_pid) = self
                            .kernel
                            .tasks
                            .lock()
                            .unwrap()
                            .virtual_process_id(host_result as i32)
                        {
                            trace!(
                                "pidns wait4 tid={tid}: result real={} virtual={virtual_pid}",
                                host_result
                            );
                            regs.rax = virtual_pid as u64;
                        } else {
                            trace!(
                                "pidns wait4 tid={tid}: no virtual result for real={host_result}"
                            );
                        }
                    }
                    ExitAction::WaitId { info } if info != 0 => {
                        let task = task_for(&self.kernel, tid)?;
                        translate_waitid_siginfo(&self.kernel, &task, info)?;
                    }
                    _ => {}
                }
                set_regs(tid, &regs)?;
            }
            ExitAction::Clone { virtual_child, .. } => {
                self.kernel
                    .tasks
                    .lock()
                    .unwrap()
                    .cancel_fork_child(virtual_child);
            }
            _ => {}
        }
        ptrace(libc::PTRACE_CONT, tid, 0, 0)
    }
}

/// Prepared lifecycle action plus whether the tracee must remain stopped
/// until a traced child relinquishes its exit status.
struct PreparedSyscall {
    action: ExitAction,
    /// Real child pid for a blocking exact-child wait, when ptrace owns it.
    defer: Option<i32>,
}

/// Configure and resume the initial child after its `PTRACE_TRACEME` stop.
///
/// This happens before the Sentry [`Kernel`] exists; lifecycle trace events
/// begin only after the child later installs its seccomp filter.
pub fn start_initial_tracee(tid: i32) -> io::Result<()> {
    let options = libc::PTRACE_O_TRACESYSGOOD
        | libc::PTRACE_O_TRACESECCOMP
        | libc::PTRACE_O_TRACECLONE
        | libc::PTRACE_O_TRACEFORK
        | libc::PTRACE_O_TRACEVFORK
        | libc::PTRACE_O_TRACEEXIT
        | libc::PTRACE_O_EXITKILL;
    ptrace(libc::PTRACE_SETOPTIONS, tid, 0, options as usize)?;
    ptrace(libc::PTRACE_CONT, tid, 0, 0)
}

/// Enter trace mode in the initial child and stop until the supervisor has
/// installed ptrace options.
pub fn trace_me_and_stop() -> io::Result<()> {
    ptrace(libc::PTRACE_TRACEME, 0, 0, 0)?;
    // SAFETY: raise targets the calling process and has no pointer arguments.
    if unsafe { libc::raise(libc::SIGSTOP) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn task_for(kernel: &Kernel, real_tid: i32) -> io::Result<Arc<crate::task::Task>> {
    kernel
        .tasks
        .lock()
        .unwrap()
        .get(real_tid)
        .ok_or_else(|| io::Error::from_raw_os_error(errno::ESRCH))
}

fn translate_optional_process(
    kernel: &Kernel,
    caller: &crate::task::Task,
    register: &mut u64,
) -> io::Result<()> {
    let virtual_pid = *register as u32 as i32;
    let real = if virtual_pid == 0 {
        caller.real_tgid
    } else {
        kernel
            .tasks
            .lock()
            .unwrap()
            .real_process_id(virtual_pid)
            .ok_or_else(|| io::Error::from_raw_os_error(errno::ESRCH))?
    };
    *register = real as u64;
    Ok(())
}

fn translate_wait_selector(kernel: &Kernel, register: &mut u64) -> io::Result<()> {
    let pid = *register as u32 as i32;
    if pid > 0 {
        *register = kernel
            .tasks
            .lock()
            .unwrap()
            .real_process_id(pid)
            .ok_or_else(|| io::Error::from_raw_os_error(errno::ECHILD))? as u64;
    } else if pid < -1 {
        let group = -pid;
        let real = kernel
            .tasks
            .lock()
            .unwrap()
            .real_process_id(group)
            .ok_or_else(|| io::Error::from_raw_os_error(errno::ECHILD))?;
        *register = (-real) as u64;
    }
    Ok(())
}

fn translate_waitid_selector(kernel: &Kernel, which: i32, register: &mut u64) -> io::Result<()> {
    // P_PID=1 and P_PGID=2 carry namespace IDs; P_ALL=0 ignores id.
    if matches!(which, 1 | 2) && *register != 0 {
        *register = kernel
            .tasks
            .lock()
            .unwrap()
            .real_process_id(*register as i32)
            .ok_or_else(|| io::Error::from_raw_os_error(errno::ECHILD))? as u64;
    }
    Ok(())
}

fn translate_waitid_siginfo(
    kernel: &Kernel,
    task: &crate::task::Task,
    info: u64,
) -> io::Result<()> {
    // x86-64 siginfo_t places si_pid at byte 16 for SIGCHLD records.
    let bytes = child_mem::read(task.mem_pid(), info + 16, 4)?;
    let real_pid = i32::from_le_bytes(bytes.try_into().expect("siginfo pid"));
    if let Some(virtual_pid) = kernel.tasks.lock().unwrap().virtual_process_id(real_pid) {
        child_mem::write(task.mem_pid(), info + 16, &virtual_pid.to_le_bytes())?;
    }
    Ok(())
}

/// Read and validate the clone3 v0 argument header.
///
/// Avisor lets the host kernel validate pointer fields and execute the real
/// clone, but it must inspect flags before reserving the virtual child. Flags
/// that create persistent host PID objects or request host namespaces are
/// rejected because their results cannot be represented by the Sentry PID
/// namespace. `CLONE_PARENT_SETTID` remains host-backed, as it is for legacy
/// clone: glibc requires that word for pthread lifecycle bookkeeping.
fn clone3_flags(task: &crate::task::Task, address: u64, size: u64) -> io::Result<i32> {
    if size < CLONE_ARGS_SIZE_VER0 {
        return Err(io::Error::from_raw_os_error(errno::EINVAL));
    }
    let flags = clone3_flags_raw(task, address)?;
    let namespace_flags = (CLONE_NEWNS
        | CLONE_NEWCGROUP
        | CLONE_NEWUTS
        | CLONE_NEWIPC
        | CLONE_NEWUSER
        | CLONE_NEWNET) as u32 as u64
        | CLONE_NEWPID_U64;
    let unsupported = CLONE_PIDFD | CLONE_CLEAR_SIGHAND | CLONE_INTO_CGROUP | namespace_flags;
    if flags & unsupported != 0 {
        return Err(io::Error::from_raw_os_error(errno::EPERM));
    }
    // VER1 adds set_tid/set_tid_size at offsets 64 and 72. Explicit PID
    // selection cannot be virtualized because those values name host PIDs.
    if size >= 80 {
        let extension = child_mem::read(task.mem_pid(), address + 64, 16)?;
        let set_tid_size =
            u64::from_le_bytes(extension[8..16].try_into().expect("clone3 set_tid_size"));
        if set_tid_size != 0 {
            return Err(io::Error::from_raw_os_error(errno::EPERM));
        }
    }
    if flags >> 32 != 0 {
        return Err(io::Error::from_raw_os_error(errno::EPERM));
    }
    Ok(flags as i32)
}

/// Read the flags word from a guest `struct clone_args`.
fn clone3_flags_raw(task: &crate::task::Task, address: u64) -> io::Result<u64> {
    let bytes = child_mem::read(task.mem_pid(), address, 8)?;
    Ok(u64::from_le_bytes(
        bytes.try_into().expect("clone3 flags word"),
    ))
}

fn get_regs(tid: i32) -> io::Result<libc::user_regs_struct> {
    let mut regs = std::mem::MaybeUninit::<libc::user_regs_struct>::uninit();
    ptrace(libc::PTRACE_GETREGS, tid, 0, regs.as_mut_ptr() as usize)?;
    // SAFETY: successful PTRACE_GETREGS initialized the complete structure.
    Ok(unsafe { regs.assume_init() })
}

fn set_regs(tid: i32, regs: &libc::user_regs_struct) -> io::Result<()> {
    ptrace(
        libc::PTRACE_SETREGS,
        tid,
        0,
        regs as *const libc::user_regs_struct as usize,
    )
}

fn event_message(tid: i32) -> io::Result<u64> {
    let mut message = 0u64;
    ptrace(
        libc::PTRACE_GETEVENTMSG,
        tid,
        0,
        &mut message as *mut u64 as usize,
    )?;
    Ok(message)
}

/// Emit the machine state attached to a fatal synchronous signal.
///
/// Failure to read diagnostic state must never change signal delivery, so
/// ptrace errors are logged and otherwise ignored.
fn trace_fatal_signal(tid: i32, signal: i32) {
    // SAFETY: zero is a valid initial byte pattern for the kernel siginfo
    // output record, and PTRACE_GETSIGINFO fills it for this signal stop.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let info_result = ptrace(
        libc::PTRACE_GETSIGINFO,
        tid,
        0,
        (&raw mut info).cast::<libc::c_void>() as usize,
    );
    let regs = get_regs(tid);
    match (info_result, regs) {
        (Ok(()), Ok(regs)) => {
            // SAFETY: SIGSEGV/SIGBUS/SIGILL use the sigfault union member,
            // whose first pointer is exposed by libc's si_addr accessor.
            let address = unsafe { info.si_addr() } as usize;
            trace!(
                "fatal signal {signal} for tid {tid}: si_code={}, \
                 si_addr={address:#x}, rip={:#x}, rsp={:#x}, rax={:#x}, \
                 rdi={:#x}, rbx={:#x}, r12={:#x}, eflags={:#x}",
                info.si_code,
                regs.rip,
                regs.rsp,
                regs.rax,
                regs.rdi,
                regs.rbx,
                regs.r12,
                regs.eflags
            );
        }
        (info, regs) => {
            trace!(
                "fatal signal {signal} for tid {tid}: \
                 PTRACE_GETSIGINFO={info:?}, PTRACE_GETREGS={regs:?}"
            );
        }
    }
}

fn ptrace(request: u32, tid: i32, address: usize, data: usize) -> io::Result<()> {
    // SAFETY: pointer arguments are request-specific and supplied by the
    // wrappers above; tids belong to descendants traced by this supervisor.
    let result = unsafe {
        libc::ptrace(
            request,
            tid,
            address as *mut libc::c_void,
            data as *mut libc::c_void,
        )
    };
    if result < 0 {
        let error = io::Error::last_os_error();
        trace!("ptrace request={request} tid={tid} failed: {error}");
        Err(error)
    } else {
        Ok(())
    }
}
