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
//! ## Stage 25: generation-based event wakeups
//!
//! The Stage 14 reactor swept every pending operation at two-millisecond
//! intervals. Stage 25 replaces that timer with [`ReactorWake`], a
//! generation counter plus a Tokio notification. Every readiness-relevant
//! Sentry state transition publishes one generation, while the netstack pump
//! publishes after packet/timer progress. Deadline-bearing continuations arm
//! one sleep for the nearest known deadline. The generation is sampled
//! before a sweep and checked after the notification future is enabled, so a
//! state change racing with registration cannot be lost.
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
//!   9P-free), so one task can sweep the `Vec` after an explicit wake while
//!   retaining deterministic completion ordering.
//!   The only `.await` inside a poll is signal delivery's staging-gate
//!   acquire, which the pre-tokio reactor also waited on (it spun there).
//! - The command channel is a `tokio::sync::mpsc::UnboundedSender`, whose
//!   `send` is synchronous — the main reaper thread (no runtime context)
//!   keeps calling [`ReactorHandle::cancel_task`] exactly as before.
//!
//! Stage 12 introduced sleeps; Stage 14 adds readiness waits, blocking
//! socket operations, and scalar/vectored virtual-pipe I/O continuations.

use std::io;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use tokio::task::JoinHandle;

use crate::seccomp;
use crate::handlers::Kernel;
use crate::pollables::{
    PendingEpollWait, PendingEventFdWrite, PendingPipeRead, PendingPipeWrite,
    PendingPoll, PendingPollableRead, PendingUnixDatagramRead, PendingUnixDatagramWrite,
    PendingUnixStreamRead, PendingUnixStreamWrite,
};
use crate::signal::{PendingSignalSuspend, PendingSignalWait};
use crate::sock::{PendingAccept, PendingConnect, PendingRecv, PendingSelect, PendingSend};
use crate::time::PendingSleep;
use crate::trace;

/// Sandbox-wide readiness-change notification.
///
/// This mirrors the broad role of gVisor's `waiter.Queue`: publishers do not
/// complete syscalls themselves; they only tell the ordered reactor owner to
/// recompute readiness. The monotonically increasing generation closes the
/// race where a change occurs between a readiness snapshot and parking the
/// reactor on [`tokio::sync::Notify`].
pub struct ReactorWake {
    generation: AtomicU64,
    notify: tokio::sync::Notify,
}

impl ReactorWake {
    /// Construct a wake source with generation zero.
    pub fn new() -> Self {
        Self {
            generation: AtomicU64::new(0),
            notify: tokio::sync::Notify::new(),
        }
    }

    /// Publish one readiness-relevant state transition.
    ///
    /// The counter uses release ordering so state mutations sequenced before
    /// this call are visible to the reactor's acquire load.
    pub fn publish(&self) {
        self.generation.fetch_add(1, Ordering::Release);
        self.notify.notify_one();
    }

    fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }
}

impl Default for ReactorWake {
    fn default() -> Self {
        Self::new()
    }
}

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
    /// An `rt_sigtimedwait(2)` synchronous signal wait.
    SignalWait(PendingSignalWait),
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
            Self::SignalWait(wait) => wait.tid(),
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
            Self::SignalWait(wait) => wait.poll().await,
        }
    }

    /// Earliest intrinsic deadline that can complete this continuation.
    ///
    /// Descriptor timers (`timerfd`) and process interval timers are
    /// discovered sandbox-wide by [`Kernel::next_timer_delay`], because poll
    /// and epoll may observe them indirectly through an fd set.
    fn deadline(&self) -> Option<Instant> {
        match self {
            Self::Sleep(sleep) => sleep.deadline_instant(),
            Self::Poll(poll) => poll.deadline(),
            Self::EpollWait(epoll) => epoll.deadline(),
            Self::Select(select) => select.deadline(),
            Self::Connect(connect) => Some(connect.deadline()),
            Self::SignalWait(wait) => wait.deadline(),
            Self::Recv(_)
            | Self::Send(_)
            | Self::Accept(_)
            | Self::PipeRead(_)
            | Self::PipeWrite(_)
            | Self::PollableRead(_)
            | Self::EventFdWrite(_)
            | Self::UnixStreamRead(_)
            | Self::UnixStreamWrite(_)
            | Self::UnixDatagramRead(_)
            | Self::UnixDatagramWrite(_)
            | Self::SignalSuspend(_) => None,
        }
    }

    /// Host-backed descriptors whose readiness can change independently of
    /// guest syscalls (stdio and controlling terminals).
    fn host_waits(&self) -> Vec<(RawFd, u32)> {
        match self {
            Self::Poll(poll) => poll.host_waits(),
            Self::EpollWait(epoll) => epoll.host_waits(),
            Self::Select(select) => select.host_waits(),
            _ => Vec::new(),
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
    loop {
        // Sample before the sweep. If a publisher races with any snapshot,
        // the post-sweep generation check forces another pass instead of
        // sleeping through the transition.
        let observed_generation = kernel.reactor_wake.generation();
        trace!(
            "reactor sweep: generation {observed_generation}, {} pending operations",
            pending.len()
        );
        crate::time::expire_real_timers(&kernel);
        crate::time::expire_posix_timers(&kernel);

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
            // Completion may consume data or create capacity for another
            // pending operation that appeared earlier in this sweep.
            kernel.reactor_wake.publish();
            if let Err(error) = seccomp::respond(notify_raw, entry.notification_id, response)
                && error.raw_os_error() != Some(libc::ENOENT)
            {
                trace!("reactor response failed: {error}");
            }
        }

        let intrinsic_deadline = pending
            .iter()
            .filter_map(|entry| entry.syscall.deadline())
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
            .min();
        // Process timers can enqueue an asynchronously delivered signal even
        // when no syscall continuation is currently parked. Always include
        // their nearest deadline; otherwise an armed timer could sleep until
        // an unrelated syscall happened to publish a reactor wake.
        let nearest = intrinsic_deadline
            .into_iter()
            .chain(kernel.next_timer_delay())
            .min();

        let wake = kernel.reactor_wake.notify.notified();
        tokio::pin!(wake);
        wake.as_mut().enable();
        if !pending.is_empty() && kernel.reactor_wake.generation() != observed_generation {
            continue;
        }

        let deadline = async {
            match nearest {
                Some(delay) => tokio::time::sleep(delay).await,
                None => std::future::pending::<()>().await,
            }
        };
        let host_waits = pending
            .iter()
            .flat_map(|entry| entry.syscall.host_waits())
            .collect::<Vec<_>>();
        let external = async {
            if pending.is_empty() {
                std::future::pending::<()>().await;
            }
            match select2(wake.as_mut(), wait_host_ready(host_waits)).await {
                Either2::First(_) | Either2::Second(_) => {}
            }
        };
        match select3(receiver.recv(), external, deadline).await {
            Either3::First(command) => match command {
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
            Either3::Second(_) | Either3::Third(_) => {}
        }
    }
    trace!(
        "pending-syscall reactor stopped; discarded {} pending operations",
        pending.len()
    );
}

/// Wait for any supervisor-owned host descriptor referenced by a pending
/// poll-family syscall.
///
/// Each registration owns a duplicated fd, so cancellation simply drops the
/// `AsyncFd` and closes that duplicate. The original terminal/stdio open
/// description remains owned by the supervisor.
async fn wait_host_ready(waits: Vec<(RawFd, u32)>) {
    if waits.is_empty() {
        std::future::pending::<()>().await;
        return;
    }
    let mut futures: Vec<
        std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>,
    > = Vec::new();
    for (raw, events) in waits {
        // SAFETY: dup returns a new owned descriptor or -1 without changing
        // ownership of the supervisor's original descriptor.
        let duplicated = unsafe { libc::dup(raw) };
        if duplicated < 0 {
            continue;
        }
        // SAFETY: `duplicated` is a fresh descriptor owned by this function.
        let owned = unsafe { OwnedFd::from_raw_fd(duplicated) };
        let mut interest = tokio::io::Interest::ERROR;
        if events & libc::POLLIN as u32 != 0 {
            interest = interest.add(tokio::io::Interest::READABLE);
        }
        if events & libc::POLLOUT as u32 != 0 {
            interest = interest.add(tokio::io::Interest::WRITABLE);
        }
        // SAFETY: `owned` exclusively owns one dup for the entire AsyncFd
        // lifetime and always reports the same live descriptor.
        let Ok(async_fd) = (unsafe {
            tokio::io::unix::AsyncFd::register_with_interest(owned, interest)
        }) else {
            continue;
        };
        futures.push(Box::pin(async move {
            let _ = async_fd.ready(interest).await;
        }));
    }
    if futures.is_empty() {
        std::future::pending::<()>().await;
        return;
    }
    std::future::poll_fn(move |cx| {
        for future in &mut futures {
            if future.as_mut().poll(cx).is_ready() {
                return std::task::Poll::Ready(());
            }
        }
        std::task::Poll::Pending
    })
    .await
}
