# Stage 14 — I/O Pending-Syscall Reactor

**Milestone:** sixteen concurrent readiness waits, distributed across
`poll(2)`, `epoll_wait(2)`, `select(2)`, and `pselect6(2)`, coexist without
exhausting the maximum eight-worker syscall pool. An unrelated trapped
`clock_gettime(2)` completes before the waits are made ready.

## Concepts Learned

**A blocked guest syscall is already a continuation.** Seccomp retains the
guest task in the kernel while the notification remains unanswered. The
Sentry only needs to retain the operation's explicit state, not a Rust worker
stack.

**Readiness checking and readiness waiting are separate operations.** The old
handlers combined a nonblocking snapshot with a sleep-and-retry loop. Stage 14
keeps descriptor semantics in the snapshot helpers and moves only retry
scheduling into the reactor.

**Notification ownership remains the core invariant.** A worker owns an
immediate response. Once it registers a `PendingPoll`, `PendingEpollWait`, or
`PendingSelect`, the reactor exclusively owns the notification ID and sends
exactly one final response.

**Select fd sets are input and output.** The input bitmaps must be copied
before suspension. Completion destructively replaces them with ready bits,
including clearing every bit on timeout, and returns the number of ready
descriptors rather than the number of set memberships.

## What Was Built

- Added typed poll, epoll, and select continuations to `PendingSyscall`.
- Passed the shared `Kernel` into the reactor so it can inspect current fd and
  netstack readiness without duplicating state.
- Split poll readiness into a nonblocking snapshot used by workers and the
  reactor.
- Split epoll readiness into a nonblocking snapshot while preserving
  level-trigger, edge-trigger, and one-shot bookkeeping.
- Migrated `poll`, `ppoll`, `epoll_wait`, and `epoll_pwait` to the
  immediate-or-pending dispatch path.
- Migrated `select` and `pselect6`, retaining translated fd sets and rebuilding
  their destructive output bitmaps on readiness or timeout.
- Removed the final synchronous poll retry loop so every readiness API shares
  one nonblocking snapshot implementation.
- Added `io_pending_reactor.c`, which combines sixteen virtual-pipe poll,
  epoll, select, and pselect waits and verifies worker availability, eventual
  wakeup, and zero-timeout fd-set clearing.

## End-to-End Flow

1. A guest thread enters any poll, epoll, or select readiness wait.
2. A syscall worker validates the request and computes a zero-time readiness
   snapshot.
3. If no fd is ready and the timeout is nonzero, the worker registers a typed
   continuation with the reactor and returns to the worker pool.
4. The reactor checks notification validity and recomputes readiness every
   two milliseconds.
5. Pipe state changes make the watched read end ready.
6. The reactor writes pollfd or epoll-event output to guest memory and sends
   the final seccomp response.
7. The kernel resumes the guest thread in the original syscall.

## Run and Verify

```sh
cargo test --test syscalls stage14_io_pending_reactor_prevents_worker_starvation -- --nocapture
cargo test --test syscalls stage4_pollables_and_proc -- --nocapture
cargo test --test syscalls stage4_epoll_echo_concurrent_connections -- --nocapture
cargo test --workspace
cargo build --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Native comparison:

```sh
cc -static -O2 -pthread -o /tmp/io-pending-reactor \
  tests/programs/io_pending_reactor.c
strace -f -e trace=poll,epoll_wait,select,pselect6,clock_gettime \
  /tmp/io-pending-reactor
```

## Known Limitations and Divergences

- Readiness is sampled every two milliseconds instead of being woken directly
  by descriptor wait queues.
- Blocking pipe reads/writes, socket operations, and `rt_sigsuspend` can still
  occupy workers.
- `epoll_pwait`, `ppoll`, and `pselect6` still ignore their temporary signal
  masks, as documented in the syscall matrix.
- The pending list is scanned linearly; this stage targets worker
  availability, not high-cardinality event-loop performance.

**History:** [Stage 14 implementation](https://github.com/hustxiaoc/microvisor/commit/1c1cb70).
