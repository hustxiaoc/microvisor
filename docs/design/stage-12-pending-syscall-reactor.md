# Stage 12 Pending-Syscall Reactor Design

This note records the ownership, synchronization, and semantic boundaries of
the first deferred-syscall mechanism.

## Native Linux and gVisor

Linux does not dedicate a syscall worker to a sleeping thread. The task is
placed on an hrtimer wait queue, its state becomes interruptible, and a timer
expiry or signal makes it runnable again. The kernel retains the blocked
syscall state as task state rather than as a live call stack on another
thread.

gVisor applies the same principle in user space. Its waiter subsystem lets a
syscall register an event or deadline, yield the Task, and resume when the
wait condition fires. This is broader than Rust `async`: it is part of the
Sentry's task model and integrates signals, deadlines, and file readiness.

## Microvisor Contract

Microvisor cannot resume a suspended Rust stack. Seccomp user notification
already supplies a better continuation token: the notification ID. A worker
therefore returns one of two explicit outcomes:

- `DispatchResult::Immediate(Response)`: the worker sends the response.
- `DispatchResult::Pending(PendingSyscall)`: ownership of the notification ID
  moves to the reactor, and the worker accepts another syscall.

Exactly one component owns each received notification ID. A pending operation
contains all state needed for completion; it may not borrow a worker stack.
The first variant is `PendingSyscall::Sleep`.

One ordinary OS thread runs the reactor. It receives registrations and
cancellation commands over `std::sync::mpsc`, checks pending operations every
2 ms, validates notification IDs with `SECCOMP_IOCTL_NOTIF_ID_VALID`, and
sends final responses with `SECCOMP_IOCTL_NOTIF_SEND`. There is no Tokio,
future executor, `spawn_blocking`, or hidden thread pool.

## Signals

The sleep operation retains an `Arc<Task>`, the virtual clock epoch, its
uptime-domain deadline, and the optional remainder pointer. A deliverable
virtual signal completes a relative sleep with `EINTR` after writing `rem`.
The result then passes through `signal::deliver_on_answer`, so staged guest
signal delivery is identical to the former synchronous handler path.

The 2 ms check interval preserves the Stage 5 interruption-latency bound.
Unlike native Linux or gVisor, signal delivery does not directly wake the
reactor; this bounded polling is a deliberate learning-stage simplification.

## Lifecycle and Races

- The supervisor starts the reactor before worker dispatch begins.
- Reaping a task sends `CancelTask(tid)`, removing its pending operations.
- The reactor also validates every ID before polling it. A dead task therefore
  disappears even if cancellation races registration.
- `ENOENT` from the final SEND is benign: the task died after ID validation.
- Shutdown first stops workers, then tells the reactor to discard pending
  operations and joins it while the notification listener is still open.

The reactor does not answer discarded operations during sandbox shutdown:
their guest tasks are already dead or are being killed as part of sandbox
termination.

## Current Scope

Only `nanosleep` and `clock_nanosleep` use the reactor. `rt_sigsuspend`,
socket waits, poll/select/epoll, and synchronous 9P transactions still occupy
workers. They should migrate only after their wake and cancellation semantics
are represented as explicit pending variants. In particular, the Sentry must
never perform host filesystem I/O directly when Gofer readiness is added.

The reactor uses an O(n) scan every 2 ms. This favors visible control flow and
correct ownership over a timer heap; a heap plus explicit wake source is a
future optimization only if a milestone demonstrates the need.
