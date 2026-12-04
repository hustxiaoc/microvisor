# Stage 21 — Async Sentry Runtime (tokio)

> Status: ✅ complete. Design record:
> [`docs/design/stage-21-async-runtime.md`](../design/stage-21-async-runtime.md);
> implementation:
> [commit `fa691dd`](https://github.com/provon/avisor/commit/fa691dd).

Stage 21 replaces the Sentry's blocking worker threads with one tokio
multi-thread runtime. Every guest syscall is now serviced by an async task;
the pending-syscall reactor and the netstack pump are tasks on the same
runtime. The Gofer stays a synchronous single-threaded process, and the main
thread keeps process reaping and terminal restoration.

This stage was a user-directed decision that supersedes the project's
original "no async runtime" constraint (see the design record for the
evaluation that preceded it and the trade-offs accepted).

## Concepts learned

### How gVisor schedules syscall work — and what Rust makes explicit

gVisor's Sentry is written in Go: every trapped syscall runs on its own
goroutine, and blocking (on a file, a timer, the netstack) parks the
goroutine, not an OS thread — the Go runtime multiplexes goroutines onto
threads (M:N scheduling) with a built-in netpoller. Avisor's Stage 1–20
design approximated this with a pool of 2–8 blocking OS threads: a trapped
syscall occupied one worker for its whole duration, and waits were exported
to a separate reactor thread so a sleeping guest could not starve the pool.

Tokio gives Rust the same M:N shape, but nothing is hidden: every function
that can wait must say so (`async fn`/`await`), every value crossing a
suspension point must be `Send`, and the scheduler must be built and shut
down by hand. The conversion is therefore a precise map of *where the
Sentry can block*:

- the 9P round-trip to the Gofer (~60 call sites),
- the shared exec/signal staging gate,
- legacy 5 ms sleep-poll loops in the pollable-fd read/write paths,
- unbounded host I/O (fsync, dup'd-tty reads) — moved to `spawn_blocking`.

Everything else (netstack snapshots, signal tables, memory virtualization,
`process_vm_readv`) never blocked and stays synchronous.

### Readiness on a fd whose dequeue ioctl cannot be non-blocking

`SECCOMP_IOCTL_NOTIF_RECV` blocks when the notification queue is empty, and
`O_NONBLOCK` does not reliably turn that into `EAGAIN` (observed blocking on
a 5.15 kernel). A naive `AsyncFd` loop that calls RECV on every readiness
edge can therefore wedge an executor thread forever — and an edge does not
even guarantee a queued notification (a ptrace-traced child can hold an
unanswered one). The accept loop combines three guards:

1. one **single consumer** task, so "readable" implies "non-empty for us";
2. a level-triggered zero-timeout `poll(2)` after each edge, confirming a
   queued notification before the ioctl (the pre-tokio worker's discipline);
3. `clear_ready()` after every attempt — re-arming tokio's oneshot
   registration on a still-readable fd fires immediately, so a backlog
   drains one notification per iteration and an empty queue pends.

### Structured concurrency with a natural bound

The accept task spawns one task per notification into a `JoinSet`. This
cannot flood: a guest thread blocks until its notification is answered, so
live dispatch tasks never outnumber guest threads. The `awaiting_answer`
bookkeeping and exactly-once response rule are unchanged, and tasks are
never cancelled between dequeue and answer — shutdown drains the `JoinSet`
with the same 2 s grace the pool had, aborting only genuinely stuck tasks
(which process exit took before).

### Locks across `.await`

Spawned futures must be `Send`, and `std::sync::MutexGuard` is not — so no
std guard may live across an `.await`. The compiler enumerates every
violation; each was fixed by scoping the guard, preserving the documented
`files` → `gofer` lock order. Exactly one lock became a
`tokio::sync::Mutex`: the Gofer client, which is legitimately held across
9P awaits. `Drop` cannot await at all, so `OpenFile`'s fid-clunk moved to an
unbounded channel drained by a task (`Tclunk` on receipt) — the "clunk when
the last descriptor copy dies" semantic without ever blocking a destructor.

### What could not become a semaphore

The exec/signal staging gate looked like a textbook
`tokio::sync::Semaphore` — until noticing the release side runs **inside
the sandbox child** (the exec trampoline zeroes a word in the shared staging
mapping after consuming its payload). A child can zero a shared word but
could never return a permit to the parent's runtime, so the gate word stays
in shared memory; only the *waiting* moved (the 1 ms CAS+sleep loop now runs
on the blocking pool). The gate is acquired only when a signal delivery
actually stages a frame, so the no-signal hot path never pays for it.

### Hand-rolled `select!`

tokio's `select!` macro lives behind the `macros` feature, which stays off
(the runtime is built explicitly; no macro magic). The crate has two small
`poll_fn`-based combinators (`select2`/`select3` in `reactor.rs`) with a
documented cancellation-safety contract — each losing future is dropped, and
every use site picks futures that are safe to drop.

## Walkthrough: what changed

- `p9client.rs` — `P9Client` gained a `Wire` enum: `Blocking(RawFd)` for the
  supervisor's pre-runtime setup (the spawn sequence talks 9P before the
  runtime may exist — every fork happens first), switched once to
  `Async(UnixStream)` by `enable_async` in `run_inner`. `OpenFile::drop`
  sends the fid to the clunk drainer.
- `handlers.rs`, `fsops.rs`, `vfs.rs`, `sock.rs`, `ioctl.rs`, `shared.rs`,
  `managed.rs`, `pollables.rs`, `signal.rs`, `time.rs` — the dispatch tree
  is `async fn` where it transitively waits; ~60 gofer call sites
  `.lock().await`; dup'd-stdio reads/writes and the fsync family run in
  `spawn_blocking`; `read_fd`/`write_fd` sleep with `tokio::time::sleep`.
- `exec.rs` — staging gate wait offloaded to the blocking pool (above).
- `reactor.rs` — the reactor is one task: `select2(command, interval-tick)`
  with the unchanged 2 ms sweep; `ReactorHandle` is an unbounded sender, so
  the main-thread reaper still calls `cancel_task` synchronously. Also home
  of `select2`/`select3`.
- `supervisor.rs` — `run_inner` builds the runtime (worker threads =
  CPU count, clamp 2–8, as the pool was), spawns the accept task (owning an
  `AsyncFd` over a dup of the notify fd), the reactor, the netstack pump
  (`AsyncFd` + 10 ms tick), and the clunk drainer; the reaper loop is
  unchanged on the main thread; shutdown is one `block_on`: stop accepting →
  drain dispatches (2 s grace, then abort) → stop reactor/pump/drainer →
  close the Gofer → `runtime.shutdown_timeout`.
- `seccomp.rs` — `NotifyFd::dup` + `AsFd` so the accept task can own a
  `'static` registration.
- `AGENTS.md`, `README.md`, `docs/LEARNING_PLAN.md` — the "no async runtime"
  rule became the tokio rules (no `#[tokio::main]`, no std guards across
  `.await`, Gofer stays synchronous).

## End to end: one syscall under the new runtime

1. The guest traps; the kernel queues a notification on the listener fd.
2. The accept task's `AsyncFd` reports readable; a zero-timeout `poll(2)`
   confirms; one `SECCOMP_IOCTL_NOTIF_RECV` dequeues it.
3. A task spawns: marks the tid in `awaiting_answer`, runs
   `Kernel::dispatch(...).await`. If the handler needs the Gofer it awaits
   the client mutex (other dispatches keep running); if it must wait
   (sleep, readiness, blocking pipe/socket), it returns a `PendingSyscall`,
   which the task registers with the reactor and exits.
4. The answer goes back with `SECCOMP_IOCTL_NOTIF_SEND` — from the dispatch
   task, or later from the reactor task — and the guest resumes.
5. At sandbox exit the main thread flags shutdown; the `block_on` teardown
   drains everything in order and the Gofer sees EOF.

## How to run and verify

```sh
cargo build && cargo clippy --all-targets   # both clean, zero warnings
cargo test                                  # 63 syscall tests + 1 trace test
cargo run --release -p avisor-cli -- run /bin/echo hello
```

The full Stage 20 suite passes unchanged (no test was modified), which is
the milestone: identical guest-visible behavior with no worker threads. A
native-vs-avisor spot check (`cc -static` fixture: same output, same exit
code) and a managed `create`/`exec`/`delete` cycle were run as well.

One environment note: `stage20_managed_exec_joins_existing_virtual_kernel`
rejects `TERM=dumb` (its fixture asserts a real terminal type), so run the
suite with a real `TERM` — this predates Stage 21. The suite is also
load-sensitive: at full 64-way test parallelism on a busy machine, random
tests occasionally hit their fixed 3–15 s deadlines. This predates Stage 21
too (the pre-change binary flakes at the same rate with the same rotating
cast of tests); `--test-threads=8` runs clean repeatedly.

## Known limitations and divergences

- Stage 21 retained the reactor's 2 ms scan. Stage 25 subsequently replaced
  it with event-driven generation wakes, nearest-deadline sleeps, and
  `AsyncFd` waits; see
  [`stage-25-event-driven-reactor.md`](stage-25-event-driven-reactor.md).
- File-I/O concurrency is still bounded by the sequential Gofer and its one
  client mutex; a concurrent Gofer with tag multiplexing is the deliberate
  next lever, uncoupled from this stage.
- The host's dynamic `/bin/sh -c 'external; builtin'` segfaults (exit 139)
  both before and after this stage — a pre-existing loader/signal-frame
  limitation with that binary, not a Stage 21 regression (verified against
  the pre-change binary). Static fixtures and the managed busybox paths are
  unaffected.
- `avisor run` under `strace` cannot work: the sandbox's `PTRACE_TRACEME`
  lifecycle hook conflicts with an outer tracer. Behavior is compared via
  `strace` of the native binary plus `--trace-log` (unchanged rule).
- `docs/syscalls.md` is untouched: no syscall semantics changed.
