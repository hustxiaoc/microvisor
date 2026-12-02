# Stage 12 — Pending-Syscall Reactor

**Milestone:** more pending sleeps than the maximum eight-worker pool can
coexist while an unrelated trapped syscall completes before any sleeper
deadline. Existing clock, signal, and thread integration tests remain green.

## Concepts Learned

**Blocking a guest task does not require blocking a Sentry worker.** Native
Linux stores sleep state on the task and wakes it from an hrtimer or signal.
gVisor similarly registers wait conditions and yields its Task. With seccomp
user notification, Microvisor can use the notification ID as the suspended
syscall's continuation token.

**Notification ownership is the core invariant.** An immediate dispatch result
belongs to the worker. A pending result transfers both the operation and
notification ID to the reactor. The owner alone may send the one final
response. `ID_VALID` narrows the death race and `ENOENT` closes it.

**An explicit reactor is not an async runtime.** One OS thread owns a vector of
typed pending operations and a standard-library command channel. There are no
futures or blocking adapters. This preserves the project's inspectable,
learning-first architecture while separating computation from waiting.

## What Was Built

- `reactor.rs`: `DispatchResult`, `PendingSyscall`, registration and
  cancellation commands, notification validation, final response delivery,
  and joined shutdown.
- `time.rs`: sleep validation now produces `PendingSleep` state instead of
  running a sliced host sleep on a worker.
- `supervisor.rs`: workers transfer deferred operations; task reap cancels by
  TID; sandbox shutdown joins the reactor.
- `pending_reactor.c`: 16 concurrent 700 ms sleepers plus an unrelated clock
  syscall that must finish in less than 300 ms.

## End-to-End Flow

1. A guest enters `clock_nanosleep`; seccomp blocks it and queues a
   notification.
2. A worker validates arguments and converts the deadline into sandbox uptime.
3. The worker sends `(notification_id, PendingSleep)` to the reactor and
   immediately returns to receive more notifications.
4. The reactor checks deadline and virtual-signal state every 2 ms.
5. On completion it applies the normal signal-delivery wrapper, validates the
   notification ID, and sends the final seccomp response.
6. The kernel releases the guest thread from the original syscall.

## Run and Verify

```sh
cargo test --test syscalls stage12 -- --nocapture
cargo test --test syscalls stage -- --nocapture
cargo build --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Native comparison:

```sh
cc -static -O2 -pthread -o /tmp/pending-reactor \
  tests/programs/pending_reactor.c
strace -f -e trace=clock_nanosleep,clock_gettime /tmp/pending-reactor
```

The trace shows all sleeper threads parked concurrently in
`clock_nanosleep`, while the main thread completes its clock read and prints
`reactor ok`.

## Known Limitations and Divergences

- Virtual-signal interruption is polled every 2 ms rather than waking the
  reactor directly.
- The pending list is scanned linearly; this stage optimizes worker
  availability, not timer scalability.
- `rt_sigsuspend`, poll/select/epoll, sockets, and Gofer I/O remain
  synchronous and can still occupy workers.
- Deferred operations are discarded during sandbox shutdown because their
  tasks are being terminated.

**History:** this stage was implemented in
[`fa825d4`](https://github.com/hustxiaoc/microvisor/commit/fa825d4).
