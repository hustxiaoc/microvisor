//! Process creation under notification supervision — Stage 4's `clone`.
//!
//! ## Why CONTINUE (and not an emulated fork)
//!
//! seccomp-notify cannot *perform* a fork: the supervisor answers syscalls,
//! it cannot create a task in the child's stead, and it cannot copy an
//! address space remotely. So `clone`/`fork`/`vfork` are answered
//! `SECCOMP_USER_NOTIF_FLAG_CONTINUE`: the kernel does the real clone. The
//! consequences, all verified on the target kernel (see the stage document):
//!
//! - **Pids are real.** The parent's clone returns the host pid; `getpid`,
//!   `wait4`, and kill targets all use the same real ids. A virtual pid
//!   namespace would require rewriting the return value of a CONTINUE'd
//!   syscall — impossible — so Avisor stays honest and transparent.
//! - **The filter is inherited**, so the child's syscalls trap to the *same*
//!   notification listener, tagged with the child's own tid. One channel,
//!   many tasks; `notif.pid` disambiguates.
//! - **The Sentry snapshots** the forking process's virtual state (fd table,
//!   memory tracker, signals) at CONTINUE time; the child claims it on its
//!   first notification (the fork-snapshot protocol in `crate::task`).
//!
//! ## vfork (documented divergence)
//!
//! `CLONE_VFORK` really suspends the parent until the child *execs or exits*
//! — but our exec is a trampoline, invisible to the kernel, so the parent
//! would sleep until the child's **exit**. Sequential scripts run correctly
//! (children exit), but a vfork'd producer blocks forever if the pipe fills
//! before the parent forks the consumer. Test fixtures avoid vfork pipelines;
//! gVisor does not have this problem because its loader performs the exec.

use avisor_abi::errno;
use avisor_abi::syscall::{SYS_CLONE, SYS_FORK, SYS_VFORK};
use std::sync::atomic::Ordering;

use crate::handlers::Kernel;
use crate::seccomp::Response;
use crate::task::{
    CLONE_NEWCGROUP, CLONE_NEWIPC, CLONE_NEWNET, CLONE_NEWNS, CLONE_NEWPID, CLONE_NEWUSER,
    CLONE_NEWUTS, CLONE_SIGHAND, CLONE_THREAD, CLONE_VFORK, Task,
};
use crate::trace;

/// `clone(flags, stack, ptid, ctid, tls)` / `fork()` / `vfork()` — validate,
/// snapshot, CONTINUE. The stack/tid-pointer arguments need no emulation:
/// the kernel applies them to the real clone.
pub fn sys_clone(k: &Kernel, t: &Task, flags: i32) -> Response {
    // Namespace creation is beyond a learning sandbox: refuse cleanly.
    let namespaces =
        CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET;
    if flags & namespaces != 0 {
        trace!("clone(flags={flags:#x}): namespace creation -> EPERM");
        return Response::ReturnErrno(errno::EPERM);
    }
    // CLONE_THREAD requires VM|FS|FILES|SIGHAND per sched.h; we don't enforce
    // (the kernel validates on CONTINUE) — the Sentry's snapshot model keys
    // off CLONE_VM alone (see Process::snapshot_for_clone).
    let _ = (CLONE_THREAD, CLONE_SIGHAND);

    let snapshot = t.proc_.snapshot_for_clone(flags);
    k.tasks
        .lock()
        .unwrap()
        .queue_fork_child(t.real_tid, snapshot, t.keepcaps.load(Ordering::Relaxed));
    // Stage 11: a real fork inherits the parent's page-cache references —
    // the shared arena's pages are already shared, so only the refcounts
    // move. (CLONE_THREAD shares the Process itself; nothing to bump.)
    if flags & CLONE_THREAD == 0 {
        crate::shared::inherit(k, t);
    }

    if flags & CLONE_VFORK != 0 {
        trace!("vfork from tid {} (parent sleeps until child's exit; documented)", t.real_tid);
    } else {
        trace!("clone(flags={flags:#x}) from tid {} -> CONTINUE", t.real_tid);
    }
    Response::Continue
}

/// The clone-family names for trace lines.
pub fn clone_name(nr: i32) -> &'static str {
    match nr {
        SYS_CLONE => "clone",
        SYS_FORK => "fork",
        SYS_VFORK => "vfork",
        _ => "clone?",
    }
}
