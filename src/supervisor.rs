//! The supervisor loop: receives trapped syscalls from sandboxed children
//! and answers them.
//!
//! This is a miniature of the Sentry's syscall-dispatch loop
//! ([`pkg/sentry/kernel`](https://github.com/google/gvisor/tree/master/pkg/sentry/kernel)).
//! Where gVisor dispatches a trapped syscall into a full reimplementation of
//! the Linux kernel, Stage 0 dispatches exactly one syscall (`getpid`) with
//! two possible policies. Later stages grow this module into the worker pool
//! and handler table described in `docs/LEARNING_PLAN.md`.
//!
//! Topology note: the supervisor is the *parent* of the sandbox. It installed
//! the filter on itself, forked, and now holds the notification fd; the child
//! inherited the filter (so its syscalls are trapped) but closed its copy of
//! the fd (so only the parent can answer them).

use std::io;
use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;

use crate::SYS_GETPID_X86_64;
use crate::seccomp::{self, Notification, NotifyFd, Response};

/// How to answer a trapped `getpid`.
pub enum GetpidPolicy {
    /// Always answer with this value, regardless of the real pid.
    ///
    /// Proves the milestone: the sandboxed program observes a pid the kernel
    /// never chose, so the supervisor fully controls syscall results.
    Fake(i64),
    /// Answer with the caller's real pid, taken from the notification
    /// metadata (`seccomp_notif.pid`).
    ///
    /// Proves the interception path can be made transparent — the mode the
    /// `microvisor run` skeleton uses until Stage 4 introduces virtual pids.
    Transparent,
}

/// Services notifications from one sandboxed child until it exits.
pub struct Supervisor {
    notify: NotifyFd,
    child_pid: libc::pid_t,
    policy: GetpidPolicy,
}

/// How long to wait for a notification before re-checking child liveness.
///
/// We cannot rely on the notify fd becoming readable at child exit: the
/// kernel only fails `RECV` with `ENOSYS` once *every* task under the filter
/// is gone, and the supervisor itself is under the filter (it installed it),
/// so that never happens while we live. A bounded `poll(2)` plus a
/// non-blocking `waitpid` is the pragmatic Stage 0 answer; Stage 4 replaces
/// this with proper pidfd-based child tracking.
const POLL_TIMEOUT_MS: i32 = 100;

impl Supervisor {
    /// Take ownership of the notification fd and the child's pid.
    pub fn new(notify: NotifyFd, child_pid: libc::pid_t, policy: GetpidPolicy) -> Self {
        Self {
            notify,
            child_pid,
            policy,
        }
    }

    /// Run the loop until the child exits; return its exit status.
    pub fn run(&mut self) -> io::Result<ExitStatus> {
        loop {
            // 1. Liveness first: if the child already exited, we are done.
            if let Some(status) = try_reap(self.child_pid)? {
                return Ok(status);
            }

            // 2. Wait (bounded) for the next trapped syscall.
            if !poll_readable(self.notify.raw(), POLL_TIMEOUT_MS)? {
                continue;
            }
            let notif = match seccomp::recv_notification(self.notify.raw()) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };

            // 3. Dispatch. Stage 0 handles exactly one syscall.
            self.dispatch(&notif)?;
        }
    }

    /// Route one notification to its handler. This `match` is the seed of
    /// the full syscall dispatch table that Stage 1 grows out of.
    fn dispatch(&mut self, notif: &Notification) -> io::Result<()> {
        if notif.data.nr == SYS_GETPID_X86_64 {
            let value = match self.policy {
                GetpidPolicy::Fake(v) => v,
                GetpidPolicy::Transparent => i64::from(notif.pid),
            };
            println!(
                "supervisor: trapped getpid from pid {} (notification id {}), injecting {value}",
                notif.pid, notif.id
            );
            self.answer(notif.id, Response::ReturnValue(value))
        } else {
            // Our filter only traps getpid, so reaching this arm means the
            // filter and the dispatcher disagree — a bug on our side. Refuse
            // explicitly rather than letting anything slip through silently;
            // a supervisor must never assume its filter is complete.
            self.answer(notif.id, Response::ReturnErrno(libc::ENOSYS))
        }
    }

    /// Send a response, tolerating the child having died in the meantime.
    fn answer(&self, id: u64, response: Response) -> io::Result<()> {
        // The child may die between RECV and SEND (e.g. killed externally).
        // ID_VALID narrows that race window; a task dying right after the
        // check makes SEND fail with ENOENT, which we treat the same way:
        // there is simply nothing left to answer.
        if !seccomp::notification_id_valid(self.notify.raw(), id) {
            return Ok(());
        }
        match seccomp::respond(self.notify.raw(), id, response) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

/// Non-blocking reap: `Some(status)` if the child has exited, `None` if it
/// is still running.
fn try_reap(pid: libc::pid_t) -> io::Result<Option<ExitStatus>> {
    let mut status = 0;
    // SAFETY: `status` is a valid, writable c_int; waitpid with WNOHANG
    // returns immediately, with 0 meaning "still running".
    let ret = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    if ret == 0 {
        Ok(None)
    } else {
        Ok(Some(ExitStatus::from_raw(status)))
    }
}

/// Wait up to `timeout_ms` for `fd` to become readable. Returns `Ok(false)`
/// on timeout.
fn poll_readable(fd: libc::c_int, timeout_ms: i32) -> io::Result<bool> {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `pfd` is a valid, writable pollfd array of length 1 for the
    // duration of the call.
    let ret = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ret > 0 && pfd.revents & libc::POLLIN != 0)
}
