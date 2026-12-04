# Stage 21 Async Sentry Runtime Design

This note records the decision and the design for replacing the Sentry's
blocking worker threads with a tokio multi-thread runtime. It is a deviation
record: it supersedes the "no async runtime" architecture constraint, by
explicit user decision, and the stage-12/stage-14 wording that promised one.

## Background and decision

Before Stage 21 the Sentry serviced guest syscalls on a pool of 2–8 blocking
OS threads (`worker_loop`): each worker serialized `poll(2)` +
`SECCOMP_IOCTL_NOTIF_RECV` behind one mutex, ran `Kernel::dispatch`
synchronously, and answered. Deferred waits lived on a single reactor thread
scanning every 2 ms, and a third thread pumped the netstack every 10 ms.

An evaluation of replacing the pool with tokio tasks concluded that the
worker pool was not the system's bottleneck (the single-threaded Gofer and
its global client mutex are), that the reactor already solved the waiting
problem, and that a viral `async` conversion would cut against the project's
clarity rules. The user reviewed that evaluation and chose the tokio
conversion anyway. This document records the design that decision produced.

The honest framing: gVisor's real Sentry is already M:N — Go goroutines
parked in the `waiter` subsystem plus a netpoller. A blocking thread per
in-flight syscall was our deliberate simplification, not gVisor's
architecture. Moving to a runtime converges toward gVisor's shape; the cost
is that Rust makes the scheduling explicit and viral in a way Go hides.

## What runs where

| Before | After |
| --- | --- |
| 2–8 worker OS threads + dequeue mutex | One tokio runtime; one `AsyncFd` accept task; one spawned task per notification |
| Reactor OS thread (2 ms `recv_timeout` loop) | Reactor task: `select!` over the command channel and a 2 ms `interval` |
| Netstack pump OS thread (10 ms tick) | Pump task: `select!` over packet-fd readiness and a 10 ms `interval` |
| Main-thread reaper loop (`waitpid`, ptrace, lifecycle) | Unchanged; drives async shutdown through one `block_on` |
| Gofer: synchronous single-threaded process | Unchanged — no async in `avisor-gofer` |

The runtime is built explicitly with `tokio::runtime::Builder` in
`Sandbox::run_inner`, after the supervisor's forks (forking a process with a
live runtime would inherit broken executor state), with worker threads sized
to the CPU count exactly as the old pool was. There is no `#[tokio::main]`;
the CLI stays synchronous.

## Design decisions

1. **One accept task, no dequeue mutex.** A single task owns the notification
   fd through `tokio::io::unix::AsyncFd`. Because it is the only consumer,
   "fd readable ⇒ `SECCOMP_IOCTL_NOTIF_RECV` will not block" holds without
   any lock. This matters because the ioctl cannot be made reliably
   non-blocking: `O_NONBLOCK` behavior for `NOTIF_RECV` is
   kernel-version-dependent (observed blocking on 5.15; see `seccomp.rs`).
   The loop takes a readable guard, dequeues exactly one notification, then
   calls `clear_ready()`: re-arming the oneshot registration on a
   still-readable fd fires immediately, so a non-empty queue drains one
   notification per iteration and an empty queue pends. The `AsyncFd` owns a
   dup of the notify fd so the task is `'static`; responses keep using the
   original fd number, whose liveness is guaranteed by draining all tasks
   before the `Sandbox` (the fd owner) is dropped.

2. **One spawned task per notification.** In-flight tasks are naturally
   bounded: a guest thread blocks until its notification is answered, so the
   number of live dispatch tasks never exceeds the number of guest threads.
   Each task runs `Kernel::dispatch(...).await` and then follows the exact
   worker logic that preceded it — immediate answer, or transfer to the
   reactor. The `awaiting_answer` bookkeeping and the exactly-once response
   rule are unchanged; tasks are never cancelled between dequeue and answer
   (shutdown drains with the same grace bounds the pool had).

3. **The 9P client is async; the Gofer is not.** `P9Client` runs on a tokio
   `UnixStream`; `Kernel.gofer` is a `tokio::sync::Mutex` and every handler
   `.lock().await`s it. The Gofer is sequential, so mutex-serialized
   transactions preserve the previous semantics exactly — what changes is
   that a waiting dispatch no longer pins an OS thread. Tag-multiplexed
   pipelining and a concurrent Gofer remain possible future work and are
   *not* required by this stage.

4. **`OpenFile::drop` cannot block, so clunks are queued.** `Drop` runs on
   arbitrary threads (reactor task, reaper thread) and cannot lock an async
   mutex. Dropping the last reference to an open file now sends the fid over
   an unbounded channel; a drainer task receives fids and performs the 9P
   `Tclunk`. This preserves the "clunk when the last descriptor copy dies"
   semantic without ever blocking a `Drop`.

5. **The staging gate stays a shared word; only the waiting moves.** The
   one-per-sandbox exec/signal staging region was guarded by a 1 ms spin on
   an atomic, reached from every answer path that delivers a signal
   (`deliver_on_answer`). A Sentry-local `tokio::sync::Semaphore` cannot
   replace it: the release side runs *inside the sandbox child* (the exec
   trampoline zeroes the gate word in the shared staging mapping after
   consuming its payload), and a child can zero a shared word but could
   never return a permit to the parent's runtime. The gate word therefore
   stays in shared memory with its owner-pid/reaping semantics unchanged;
   the contended CAS+sleep wait now runs on the blocking thread pool
   (`spawn_blocking`), so a busy gate never parks an executor worker. The
   gate is only touched when a signal delivery actually stages, so the
   no-signal hot path pays nothing.

6. **Legacy blocking loops await.** `read_fd`/`write_fd`'s 5 ms sleep-poll
   loops use `tokio::time::sleep` — a mechanical conversion with unchanged
   semantics.

7. **Unbounded host blocking moves to `spawn_blocking`.** Raw `read`/`write`
   on dup'd stdio/tty fds and the `fsync`/`fdatasync`/`sync` family can block
   indefinitely and must not pin a runtime worker. Bounded host calls
   (`process_vm_readv`, `/proc` readers, zero-timeout `poll` snapshots, tty
   ioctls) stay inline, as documented at each site.

8. **The reactor stays a single ordered owner.** Pending syscalls need one
   place that observes deadlines, fd readiness, and virtual signals in a
   defined order (mirroring gVisor's `pkg/waiter`). It becomes a task, not
   N tasks: the 2 ms tick that bounds virtual-signal interruption latency is
   unchanged, and `ReactorHandle` remains a synchronous-send handle so the
   main-thread reaper can cancel a dead task's entries.

9. **Send-ness is enforced by restructuring, not by `unsafe`.** Spawned
   futures must be `Send`, so no `std::sync::MutexGuard` may live across an
   `.await`. Guards are scoped to drop before every await, preserving the
   documented `files` → `gofer` lock order. Only the Gofer client mutex
   became a tokio mutex — it is the one lock legitimately held across awaits.

## Invariants preserved

- Exactly one seccomp response per notification; `ENOENT` on a dead task is
  still tolerated, never fatal.
- Sentry/Gofer separation: the Sentry performs no host file I/O; the async
  client changes transport mechanics, not the boundary.
- The guest-visible behavior of every syscall family; no handler semantics
  changed, only their scheduling.
- Shutdown ordering: stop accepting → drain dispatch tasks (2 s grace) →
  stop reactor/pump/drainer → close the Gofer → reap it.

## Consequences and divergences

- The "no async runtime" constraint and the stage-12/14 roadmap wording are
  superseded; `AGENTS.md` now states the tokio rules (no `#[tokio::main]`,
  no std guards across `.await`, Gofer stays synchronous).
- Stage 21 retained the reactor's 2 ms scan. Stage 25 subsequently replaced
  it with event-driven generation wakes, nearest-deadline sleeps, and
  `AsyncFd` waits; see
  [`stage-25-event-driven-reactor.md`](stage-25-event-driven-reactor.md).
- Throughput on file-heavy loads is still bounded by the sequential Gofer —
  the known next lever is a concurrent Gofer with tag multiplexing, which
  this stage deliberately did not couple to the runtime change.
- Debugging now involves async stack traces; `trace!` logging is unchanged
  and remains the primary observation tool.
