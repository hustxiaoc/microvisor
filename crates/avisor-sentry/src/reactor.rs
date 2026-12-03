//! Deferred syscall completion for operations that wait without doing work.
//!
//! Native Linux parks a task that calls `nanosleep(2)` on an hrtimer wait
//! queue; the thread entering the syscall does not occupy a separate kernel
//! worker. gVisor follows the same shape through its waiter subsystem
//! ([`pkg/waiter`](https://github.com/google/gvisor/tree/master/pkg/waiter)):
//! syscall implementations register a wait condition, yield the task, and
//! resume it when a deadline or readiness event fires.
//!
//! Avisor cannot yield and resume Rust call stacks, and seccomp user
//! notification deliberately keeps the guest task blocked until the Sentry
//! sends a response. This module therefore owns pending notification IDs on
//! one ordinary OS thread. Workers register typed [`PendingSyscall`] values
//! and immediately return to the notification pool; the reactor checks
//! deadlines, fd readiness, and virtual signals, then sends the final seccomp
//! response.
//! This is not an async runtime: there are no futures, executors, or hidden
//! blocking pools. Stage 12 introduced sleeps; Stage 14 adds readiness waits,
//! blocking socket operations, and scalar/vectored virtual-pipe I/O
//! continuations.

use std::io;
use std::os::fd::RawFd;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::seccomp;
use crate::handlers::Kernel;
use crate::pollables::{
    PendingEpollWait, PendingEventFdWrite, PendingPipeRead, PendingPipeWrite,
    PendingPoll, PendingPollableRead, PendingUnixDatagramRead, PendingUnixDatagramWrite,
    PendingUnixStreamRead, PendingUnixStreamWrite,
};
use crate::signal::PendingSignalSuspend;
use crate::sock::{PendingAccept, PendingConnect, PendingRecv, PendingSelect, PendingSend};
use crate::time::PendingSleep;
use crate::trace;

/// Maximum delay before the reactor checks whether a virtual signal
/// interrupted a pending syscall.
///
/// Linux wakes an interruptible wait directly from signal delivery. Our
/// virtual signal set has no kernel wait queue, so a short bounded poll keeps
/// the existing Stage 5 interruption latency without occupying a worker.
pub const SIGNAL_POLL_INTERVAL: Duration = Duration::from_millis(2);

/// A syscall whose guest task remains blocked after its worker returns.
///
/// Each variant contains all state needed to decide completion without
/// retaining a worker stack. Variants must never perform host filesystem I/O;
/// Sentry/Gofer separation still applies when readiness operations are added.
pub enum PendingSyscall {
    /// A `nanosleep(2)` or `clock_nanosleep(2)` deadline.
    Sleep(PendingSleep),
    /// A `poll(2)` or `ppoll(2)` readiness wait.
    Poll(PendingPoll),
    /// An `epoll_wait(2)` or `epoll_pwait(2)` readiness wait.
    EpollWait(PendingEpollWait),
    /// A `select(2)` or `pselect6(2)` readiness wait.
    Select(PendingSelect),
    /// A blocking `accept(2)` or `accept4(2)` wait.
    Accept(PendingAccept),
    /// A blocking TCP `connect(2)` handshake.
    Connect(PendingConnect),
    /// A blocking socket `read(2)`, `recvfrom(2)`, or `recvmsg(2)`.
    Recv(PendingRecv),
    /// A blocking socket `write(2)`, `sendto(2)`, or `sendmsg(2)`.
    Send(PendingSend),
    /// A blocking virtual-pipe `read(2)`.
    PipeRead(PendingPipeRead),
    /// A blocking virtual-pipe `write(2)`.
    PipeWrite(PendingPipeWrite),
    /// A blocking eventfd, timerfd, or signalfd `read(2)`.
    PollableRead(PendingPollableRead),
    /// A blocking eventfd `write(2)`.
    EventFdWrite(PendingEventFdWrite),
    /// A blocking connected Unix stream read.
    UnixStreamRead(PendingUnixStreamRead),
    /// A blocking connected Unix stream write.
    UnixStreamWrite(PendingUnixStreamWrite),
    /// A blocking connected Unix datagram receive.
    UnixDatagramRead(PendingUnixDatagramRead),
    /// A blocking connected Unix datagram send.
    UnixDatagramWrite(PendingUnixDatagramWrite),
    /// An `rt_sigsuspend(2)` wait under a temporary signal mask.
    SignalSuspend(PendingSignalSuspend),
}

impl PendingSyscall {
    /// Return the real task ID whose notification is pending.
    pub fn tid(&self) -> i32 {
        match self {
            Self::Sleep(sleep) => sleep.tid(),
            Self::Poll(poll) => poll.tid(),
            Self::EpollWait(epoll) => epoll.tid(),
            Self::Select(select) => select.tid(),
            Self::Accept(accept) => accept.tid(),
            Self::Connect(connect) => connect.tid(),
            Self::Recv(recv) => recv.tid(),
            Self::Send(send) => send.tid(),
            Self::PipeRead(read) => read.tid(),
            Self::PipeWrite(write) => write.tid(),
            Self::PollableRead(read) => read.tid(),
            Self::EventFdWrite(write) => write.tid(),
            Self::UnixStreamRead(read) => read.tid(),
            Self::UnixStreamWrite(write) => write.tid(),
            Self::UnixDatagramRead(read) => read.tid(),
            Self::UnixDatagramWrite(write) => write.tid(),
            Self::SignalSuspend(suspend) => suspend.tid(),
        }
    }

    /// Poll one operation and return its final, signal-wrapped response when
    /// its deadline or interruption condition has fired.
    fn poll(&self, kernel: &Kernel) -> Option<seccomp::Response> {
        match self {
            Self::Sleep(sleep) => sleep.poll(),
            Self::Poll(poll) => poll.poll(kernel),
            Self::EpollWait(epoll) => epoll.poll(kernel),
            Self::Select(select) => select.poll(kernel),
            Self::Accept(accept) => accept.poll(kernel),
            Self::Connect(connect) => connect.poll(kernel),
            Self::Recv(recv) => recv.poll(kernel),
            Self::Send(send) => send.poll(kernel),
            Self::PipeRead(read) => read.poll(kernel),
            Self::PipeWrite(write) => write.poll(kernel),
            Self::PollableRead(read) => read.poll(kernel),
            Self::EventFdWrite(write) => write.poll(kernel),
            Self::UnixStreamRead(read) => read.poll(kernel),
            Self::UnixStreamWrite(write) => write.poll(kernel),
            Self::UnixDatagramRead(read) => read.poll(kernel),
            Self::UnixDatagramWrite(write) => write.poll(kernel),
            Self::SignalSuspend(suspend) => suspend.poll(kernel),
        }
    }
}

/// Result of dispatching one seccomp notification.
///
/// Immediate responses are sent by the worker that computed them. Pending
/// responses transfer ownership of the notification ID to [`Reactor`], which
/// sends exactly one response later.
pub enum DispatchResult {
    /// The notification can be answered before the worker accepts more work.
    Immediate(seccomp::Response),
    /// The guest remains blocked while the worker returns to the pool.
    Pending(PendingSyscall),
}

enum Command {
    Register {
        notification_id: u64,
        syscall: PendingSyscall,
    },
    CancelTask(i32),
    Shutdown,
}

/// Cloneable command endpoint used by workers and the supervisor reaper.
#[derive(Clone)]
pub struct ReactorHandle {
    sender: Sender<Command>,
}

impl ReactorHandle {
    /// Transfer one deferred notification from a worker to the reactor.
    ///
    /// An error means the reactor has already stopped; callers must answer
    /// the still-live notification themselves rather than leave the guest
    /// blocked forever.
    pub fn register(&self, notification_id: u64, syscall: PendingSyscall) -> io::Result<()> {
        self.sender
            .send(Command::Register {
                notification_id,
                syscall,
            })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "syscall reactor stopped"))
    }

    /// Forget all deferred notifications belonging to a reaped task.
    ///
    /// The task is already dead, so no response is required. Explicit
    /// removal prevents dead notification IDs from accumulating until their
    /// original deadlines.
    pub fn cancel_task(&self, tid: i32) {
        let _ = self.sender.send(Command::CancelTask(tid));
    }
}

/// Owner of the pending-syscall reactor thread.
///
/// The supervisor must call [`Reactor::shutdown`] before closing the seccomp
/// listener so the thread never accesses an invalid file descriptor.
pub struct Reactor {
    handle: ReactorHandle,
    thread: Option<JoinHandle<()>>,
}

impl Reactor {
    /// Start one reactor for a sandbox's seccomp listener.
    pub fn start(notify_raw: RawFd, kernel: std::sync::Arc<Kernel>) -> Self {
        let (sender, receiver) = mpsc::channel();
        let thread = std::thread::spawn(move || reactor_loop(notify_raw, receiver, kernel));
        Self {
            handle: ReactorHandle { sender },
            thread: Some(thread),
        }
    }

    /// Return a command endpoint for workers and task-reap paths.
    pub fn handle(&self) -> ReactorHandle {
        self.handle.clone()
    }

    /// Stop the reactor, discard remaining dead-or-shutting-down operations,
    /// and join its OS thread.
    pub fn shutdown(mut self) {
        let _ = self.handle.sender.send(Command::Shutdown);
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            trace!("pending-syscall reactor panicked during shutdown");
        }
    }
}

struct Entry {
    notification_id: u64,
    syscall: PendingSyscall,
}

fn reactor_loop(notify_raw: RawFd, receiver: Receiver<Command>, kernel: std::sync::Arc<Kernel>) {
    trace!("pending-syscall reactor started");
    let mut pending: Vec<Entry> = Vec::new();
    loop {
        match receiver.recv_timeout(SIGNAL_POLL_INTERVAL) {
            Ok(Command::Register {
                notification_id,
                syscall,
            }) => pending.push(Entry {
                notification_id,
                syscall,
            }),
            Ok(Command::CancelTask(tid)) => {
                pending.retain(|entry| entry.syscall.tid() != tid);
                kernel.awaiting_answer.lock().unwrap().remove(&tid);
            }
            Ok(Command::Shutdown) | Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {}
        }

        // Process interval timers share the same bounded-latency wakeup loop
        // as deferred syscalls. Expiry queues SIGALRM before blocked
        // operations inspect their virtual pending-signal set.
        crate::time::expire_real_timers(&kernel);

        let mut index = 0;
        while index < pending.len() {
            let entry = &pending[index];
            if !seccomp::notification_id_valid(notify_raw, entry.notification_id) {
                pending.swap_remove(index);
                continue;
            }
            let Some(response) = entry.syscall.poll(&kernel) else {
                index += 1;
                continue;
            };
            let entry = pending.swap_remove(index);
            kernel.awaiting_answer.lock().unwrap().remove(&entry.syscall.tid());
            if let Err(error) = seccomp::respond(notify_raw, entry.notification_id, response)
                && error.raw_os_error() != Some(libc::ENOENT)
            {
                trace!("reactor response failed: {error}");
            }
        }
    }
    trace!(
        "pending-syscall reactor stopped; discarded {} pending operations",
        pending.len()
    );
}
