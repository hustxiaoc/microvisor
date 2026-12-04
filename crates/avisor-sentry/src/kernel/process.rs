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
//! - **Host tasks are real; PIDs are virtual.** The kernel still creates the
//!   address space and task, while the Sentry reserves a guest PID here.
//!   A narrow platform return hook rewrites clone/wait lifecycle results;
//!   ordinary interception remains seccomp user notification.
//! - **The filter is inherited**, so the child's syscalls trap to the *same*
//!   notification listener, tagged with the child's own tid. One channel,
//!   many tasks; `notif.pid` disambiguates.
//! - **The Sentry snapshots** the forking process's virtual state (fd table,
//!   memory tracker, signals) at CONTINUE time; the child claims it on its
//!   first notification (the fork-snapshot protocol in `crate::task`).
//!
//! ## vfork (documented divergence)
//!
//! The lifecycle tracer executes guest vfork requests as ordinary host forks.
//! Avisor's exec is an in-process trampoline, so a real `CLONE_VFORK` parent
//! would not be released at guest exec and may resume through a libc return
//! path whose shared state the trampoline replaced. The fork substitution
//! preserves guest-visible child IDs and waits while intentionally omitting
//! vfork's temporary shared-address-space behavior. gVisor does not need this
//! platform workaround because its Sentry owns task execution directly.

use avisor_abi::errno;
use avisor_abi::syscall::{SYS_CLONE, SYS_CLONE3, SYS_FORK, SYS_VFORK};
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
    let namespaces = CLONE_NEWNS
        | CLONE_NEWCGROUP
        | CLONE_NEWUTS
        | CLONE_NEWIPC
        | CLONE_NEWUSER
        | CLONE_NEWPID
        | CLONE_NEWNET;
    if flags & namespaces != 0 {
        trace!("clone(flags={flags:#x}): namespace creation -> EPERM");
        return Response::ReturnErrno(errno::EPERM);
    }
    // CLONE_THREAD requires VM|FS|FILES|SIGHAND per sched.h; we don't enforce
    // (the kernel validates on CONTINUE) — the Sentry's snapshot model keys
    // off CLONE_VM alone (see Process::snapshot_for_clone).
    let _ = (CLONE_THREAD, CLONE_SIGHAND);

    let virtual_child = reserve_clone(k, t, flags);

    if flags & CLONE_VFORK != 0 {
        trace!(
            "vfork from real tid {} reserved virtual child {virtual_child}",
            t.real_tid
        );
    } else {
        trace!(
            "clone(flags={flags:#x}) from real tid {} reserved virtual child {virtual_child}",
            t.real_tid
        );
    }
    Response::Continue
}

/// Reserve the Sentry-side state and virtual ID for a host clone operation.
///
/// The lifecycle tracer calls this at the seccomp trace stop immediately
/// before allowing the real clone/fork/vfork to execute.
pub fn reserve_clone(k: &Kernel, t: &Task, flags: i32) -> i32 {
    let snapshot = t.proc_.snapshot_for_clone(flags);
    let virtual_child = k.tasks.lock().unwrap().queue_fork_child(
        t,
        snapshot,
        t.keepcaps.load(Ordering::Relaxed),
        flags & CLONE_THREAD != 0,
    );
    if flags & CLONE_THREAD == 0 {
        crate::shared::inherit(k, t);
    }
    virtual_child
}

/// The clone-family names for trace lines.
pub fn clone_name(nr: i32) -> &'static str {
    match nr {
        SYS_CLONE => "clone",
        SYS_CLONE3 => "clone3",
        SYS_FORK => "fork",
        SYS_VFORK => "vfork",
        _ => "clone?",
    }
}
