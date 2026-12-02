# Stage 14 I/O Pending-Syscall Reactor Design

This note defines how Microvisor parks readiness waits without occupying a
syscall worker. The migrated operations are `poll(2)`, `ppoll(2)`,
`epoll_wait(2)`, `epoll_pwait(2)`, `select(2)`, and `pselect6(2)`.

## Native Linux and gVisor

Linux readiness syscalls register the calling task on wait queues owned by the
watched file descriptions. If no descriptor is ready, the scheduler blocks
the task. A descriptor state change, timeout, or signal wakes the task, which
rechecks readiness before returning.

gVisor follows the same model through
[`pkg/waiter`](https://github.com/google/gvisor/tree/master/pkg/waiter).
Files expose readiness and event registration, while the task-blocking layer
waits for notifications and then retries the syscall operation.

## Microvisor Model

Seccomp user notification already blocks the guest thread until the Sentry
answers its notification. Microvisor therefore uses the notification ID as a
continuation token:

1. A syscall worker validates arguments and computes one nonblocking readiness
   snapshot.
2. If something is ready, the worker answers immediately.
3. Otherwise, the worker transfers a typed continuation and the notification
   ID to the pending-syscall reactor.
4. The reactor repeats nonblocking snapshots every two milliseconds.
5. Readiness, timeout, invalidation, or a virtual signal produces the one final
   seccomp response and releases the guest thread.

The reactor holds an `Arc<Kernel>` so readiness checks use the existing fd
table and netstack state. It does not duplicate descriptor state and never
performs host filesystem I/O; the Sentry/Gofer boundary remains unchanged.

## Readiness Snapshots

`poll` continuations retain a copied pollfd array. Each reactor snapshot:

- resets `revents`;
- asks virtual descriptor kinds for their Sentry readiness;
- performs a zero-time host `poll(2)` for inherited stdio and tty fds;
- drives netstack readiness through the existing helper;
- writes the completed pollfd array back only when returning.

`epoll_wait` continuations retain the epoll fd, output pointer, maximum event
count, and deadline. The interest set remains in the process fd table.
Snapshots update edge-trigger and one-shot bookkeeping exactly as the old
blocking loop did.

`select` continuations retain translated pollfds, per-fd read/write tags, the
three output fd-set pointers, bitmap size, and deadline. Completion rebuilds
the destructive Linux fd-set outputs. A descriptor ready in both sets is
returned in both sets but contributes one to select's descriptor count.

Readiness wins over a simultaneously pending signal. If nothing is ready, a
deliverable signal returns `EINTR`; an expired deadline returns zero.

## Deliberate Scope

This stage migrates every implemented readiness-wait syscall. Blocking pipe
reads, pipe writes, socket operations, and `rt_sigsuspend(2)` still occupy
workers. They require separate typed continuation state and should land in
later, independently verified stages.

The reactor uses bounded polling rather than event-driven wake registration.
That is intentionally simple and preserves the no-async-runtime constraint.
A future stage may add explicit wake commands from virtual descriptor state
changes without changing notification ownership.
