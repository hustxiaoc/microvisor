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
//! sends a response. This module therefore owns pending notification IDs in
//! one ordered place. Dispatch tasks register typed [`PendingSyscall`]
//! values and immediately return to the notification queue; the reactor
//! checks deadlines, fd readiness, and virtual signals, then sends the final
//! seccomp response.
//!
//! ## Stage 21: the reactor is a tokio task, not a thread
//!
//! Until Stage 20 the reactor owned a dedicated OS thread parked in
//! `recv_timeout`. With the Sentry on one tokio multi-thread runtime, the
//! reactor becomes one task on that runtime — but it remains a **separate,
//! single task** rather than being dissolved into per-syscall timers,
//! because pending syscalls need exactly one ordered owner:
//!
//! - Responses must be sent exactly once, in a well-defined order relative
//!   to cancellation (`cancel_task` from the reaper) and shutdown.
//! - The per-entry `poll()` logic stays synchronous and cheap (verified
//!   9P-free), so one task sweeping a `Vec` every `SIGNAL_POLL_INTERVAL`
//!   keeps the Stage 5 signal-interruption latency without a timer wheel.
//!   The only `.await` inside a poll is signal delivery's staging-gate
//!   acquire, which the pre-tokio reactor also waited on (it spun there).
//! - The command channel is a `tokio::sync::mpsc::UnboundedSender`, whose
//!   `send` is synchronous — the main reaper thread (no runtime context)
//!   keeps calling [`ReactorHandle::cancel_task`] exactly as before.
//!
//! Stage 12 introduced sleeps; Stage 14 adds readiness waits, blocking
//! socket operations, and scalar/vectored virtual-pipe I/O continuations.

use std::io;
use std::os::fd::RawFd;
use std::time::Duration;

use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use tokio::task::JoinHandle;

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
    ///
    /// Async since Stage 21 for exactly one reason: signal delivery on the
    /// answer path acquires the shared staging gate
    /// (`exec::reserve_staging`), which awaits a blocking-pool slot. Every
    /// other part of every variant stays the same synchronous, 9P-free
    /// snapshot logic the pre-tokio reactor ran.
    async fn poll(&self, kernel: &Kernel) -> Option<seccomp::Response> {
        match self {
            Self::Sleep(sleep) => sleep.poll().await,
            Self::Poll(poll) => poll.poll(kernel).await,
            Self::EpollWait(epoll) => epoll.poll(kernel).await,
            Self::Select(select) => select.poll(kernel).await,
            Self::Accept(accept) => accept.poll(kernel).await,
            Self::Connect(connect) => connect.poll(kernel).await,
            Self::Recv(recv) => recv.poll(kernel).await,
            Self::Send(send) => send.poll(kernel).await,
            Self::PipeRead(read) => read.poll(kernel).await,
            Self::PipeWrite(write) => write.poll(kernel).await,
            Self::PollableRead(read) => read.poll(kernel).await,
            Self::EventFdWrite(write) => write.poll(kernel).await,
            Self::UnixStreamRead(read) => read.poll(kernel).await,
            Self::UnixStreamWrite(write) => write.poll(kernel).await,
            Self::UnixDatagramRead(read) => read.poll(kernel).await,
            Self::UnixDatagramWrite(write) => write.poll(kernel).await,
            Self::SignalSuspend(suspend) => suspend.poll(kernel).await,
        }
    }
}

/// Result of dispatching one seccomp notification.
///
/// Immediate responses are sent by the dispatch task that computed them.
/// Pending responses transfer ownership of the notification ID to
/// [`Reactor`], which sends exactly one response later.
pub enum DispatchResult {
    /// The notification can be answered before the dispatch task accepts
    /// more work.
    Immediate(seccomp::Response),
    /// The guest remains blocked while the dispatch task finishes.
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

/// Cloneable command endpoint used by dispatch tasks and the supervisor
/// reaper. Sending is synchronous (an unbounded channel), so callers without
/// a runtime context — the main reaper thread — use it exactly as before.
#[derive(Clone)]
pub struct ReactorHandle {
    sender: UnboundedSender<Command>,
}

impl ReactorHandle {
    /// Transfer one deferred notification from a dispatch task to the reactor.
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

/// Owner of the pending-syscall reactor task.
///
/// The supervisor must call [`Reactor::shutdown`] before closing the seccomp
/// listener so the task never accesses an invalid file descriptor.
pub struct Reactor {
    handle: ReactorHandle,
    task: Option<JoinHandle<()>>,
}

impl Reactor {
    /// Start one reactor for a sandbox's seccomp listener, spawned as a task
    /// on the Sentry's tokio runtime (`runtime` is the runtime's handle —
    /// the runtime itself is built in `Sandbox::run_inner` before this).
    pub fn start(
        notify_raw: RawFd,
        kernel: std::sync::Arc<Kernel>,
        runtime: &tokio::runtime::Handle,
    ) -> Self {
        let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
        let task = runtime.spawn(reactor_loop(notify_raw, receiver, kernel));
        Self {
            handle: ReactorHandle { sender },
            task: Some(task),
        }
    }

    /// Return a command endpoint for dispatch tasks and task-reap paths.
    pub fn handle(&self) -> ReactorHandle {
        self.handle.clone()
    }

    /// Stop the reactor, discard remaining dead-or-shutting-down operations,
    /// and join its task. Async since Stage 21 — called from the shutdown
    /// `block_on` in `Sandbox::run_inner`.
    pub async fn shutdown(mut self) {
        let _ = self.handle.sender.send(Command::Shutdown);
        if let Some(task) = self.task.take()
            && task.await.is_err()
        {
            trace!("pending-syscall reactor panicked during shutdown");
        }
    }
}

struct Entry {
    notification_id: u64,
    syscall: PendingSyscall,
}

/// The outcome of a two-way race (see [`select2`]).
pub(crate) enum Either2<A, B> {
    /// The first future completed.
    First(A),
    /// The second future completed.
    Second(B),
}

/// The outcome of a three-way race (see [`select3`]).
pub(crate) enum Either3<A, B, C> {
    /// The first future completed.
    First(A),
    /// The second future completed.
    Second(B),
    /// The third future completed.
    Third(C),
}

/// Poll two futures and return whichever resolves first; the loser is
/// dropped.
///
/// This is a hand-rolled `tokio::select!`: the crate builds tokio without
/// its `macros` feature (AGENTS.md's "no macro magic" rule), so the two
/// `Future::poll` calls live here in plain sight. Polling is biased toward
/// the first future, which is how the callers order shutdown ahead of work.
///
/// Every future raced through this helper is safe to drop while pending:
/// tokio's channel `recv`, `interval::tick`, `AsyncFd::readable`, and
/// `JoinSet::join_next` leave their state untouched (a queued message, a
/// missed tick, a set readiness flag, and a finished task respectively all
/// survive for the next iteration), and a `Notify::notified` that was
/// `enable()`d at setup stays registered even when its poll is abandoned.
pub(crate) async fn select2<A, B>(a: A, b: B) -> Either2<A::Output, B::Output>
where
    A: std::future::Future,
    B: std::future::Future,
{
    use std::pin::pin;
    let mut a = pin!(a);
    let mut b = pin!(b);
    std::future::poll_fn(move |cx| {
        if let std::task::Poll::Ready(output) = a.as_mut().poll(cx) {
            return std::task::Poll::Ready(Either2::First(output));
        }
        if let std::task::Poll::Ready(output) = b.as_mut().poll(cx) {
            return std::task::Poll::Ready(Either2::Second(output));
        }
        std::task::Poll::Pending
    })
    .await
}

/// The three-way [`select2`], with the same cancellation-safety contract.
pub(crate) async fn select3<A, B, C>(a: A, b: B, c: C) -> Either3<A::Output, B::Output, C::Output>
where
    A: std::future::Future,
    B: std::future::Future,
    C: std::future::Future,
{
    use std::pin::pin;
    let mut a = pin!(a);
    let mut b = pin!(b);
    let mut c = pin!(c);
    std::future::poll_fn(move |cx| {
        if let std::task::Poll::Ready(output) = a.as_mut().poll(cx) {
            return std::task::Poll::Ready(Either3::First(output));
        }
        if let std::task::Poll::Ready(output) = b.as_mut().poll(cx) {
            return std::task::Poll::Ready(Either3::Second(output));
        }
        if let std::task::Poll::Ready(output) = c.as_mut().poll(cx) {
            return std::task::Poll::Ready(Either3::Third(output));
        }
        std::task::Poll::Pending
    })
    .await
}

async fn reactor_loop(
    notify_raw: RawFd,
    mut receiver: UnboundedReceiver<Command>,
    kernel: std::sync::Arc<Kernel>,
) {
    trace!("pending-syscall reactor started");
    let mut pending: Vec<Entry> = Vec::new();
    // The interval drives the same bounded-latency sweep the pre-tokio
    // reactor's `recv_timeout` did: commands are handled as they arrive and
    // the pending set is re-checked every SIGNAL_POLL_INTERVAL regardless.
    let mut tick = tokio::time::interval(SIGNAL_POLL_INTERVAL);
    loop {
        match select2(receiver.recv(), tick.tick()).await {
            Either2::First(command) => match command {
                Some(Command::Register {
                    notification_id,
                    syscall,
                }) => pending.push(Entry {
                    notification_id,
                    syscall,
                }),
                Some(Command::CancelTask(tid)) => {
                    pending.retain(|entry| entry.syscall.tid() != tid);
                    kernel.awaiting_answer.lock().unwrap().remove(&tid);
                }
                Some(Command::Shutdown) | None => break,
            },
            Either2::Second(_) => {}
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
            // The only `.await` a poll can reach is the staging-gate acquire
            // inside signal delivery; commands arriving meanwhile simply
            // buffer in the unbounded channel, exactly as they queued behind
            // the old reactor thread's gate spin.
            let Some(response) = entry.syscall.poll(&kernel).await else {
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
