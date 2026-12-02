# Stage 14 — I/O Pending-Syscall Reactor

**Milestone:** sixteen concurrent readiness waits, distributed across
`poll(2)`, `epoll_wait(2)`, `select(2)`, and `pselect6(2)`, coexist without
exhausting the maximum eight-worker syscall pool. An unrelated trapped
`clock_gettime(2)` completes before the waits are made ready. The same
invariant holds for sixteen concurrent blocking `accept(2)` or `connect(2)`
calls and sixteen mixed socket `read(2)`, `recvfrom(2)`, and `recvmsg(2)`
calls.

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
immediate response. Once it registers a `PendingPoll`, `PendingEpollWait`,
`PendingSelect`, `PendingAccept`, `PendingConnect`, or `PendingRecv`, the
reactor exclusively owns the notification ID and sends exactly one final
response.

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
- Migrated blocking `accept` and `accept4` while preserving immediate
  `EAGAIN` for nonblocking listeners, `EINTR`, peer-address output, and
  `SOCK_NONBLOCK`/`SOCK_CLOEXEC` on the accepted fd.
- Made the smoltcp connected-socket/fresh-listener handoff atomic with
  respect to virtual fd-table replacement.
- Removed the final synchronous poll retry loop so every readiness API shares
  one nonblocking snapshot implementation.
- Added `io_pending_reactor.c`, which combines sixteen virtual-pipe poll,
  epoll, select, and pselect waits and verifies worker availability, eventual
  wakeup, and zero-timeout fd-set clearing.
- Added `accept_pending_reactor.c`, whose sixteen listeners prove that
  blocking accepts do not starve an unrelated trapped syscall and then all
  resume after host clients connect. It also checks peer-address length,
  accepted-fd flags, and invalid `accept4` flags against Linux semantics.
- Added `PendingConnect`: the worker starts a TCP handshake once, while the
  reactor owns status polling, signal interruption, and the existing
  20-second timeout.
- Added `connect_pending_reactor.c`, which uses temporary, automatically
  removed firewall rules to keep sixteen native and sandbox connects pending
  while proving that an unrelated trapped clock syscall still completes.
- Reused the HTTP netstack tests to verify that successful blocking handshakes
  complete through `PendingConnect`, not only the starvation case.
- Added nonblocking TCP and UDP receive snapshots to the netstack while
  retaining the old blocking wrappers for callers not yet migrated.
- Added `PendingRecv` for socket-backed `read`, `recvfrom`, and `recvmsg`.
  The continuation retains flat output pointers or copied iovecs and writes
  guest memory only on data, EOF, or error completion.
- Added `recv_pending_reactor.c`, which blocks sixteen established TCP
  sockets across all three receive APIs, proves worker availability, then
  verifies every continuation resumes after the host sends one byte.

## End-to-End Flow

1. A guest thread enters a poll-family readiness wait, blocking accept, or
   blocking connect, or waits on an empty socket receive queue.
2. A syscall worker validates the request and computes a zero-time readiness
   snapshot.
3. If no fd is ready and the timeout is nonzero, the worker registers a typed
   continuation with the reactor and returns to the worker pool.
4. The reactor checks notification validity and recomputes readiness every
   two milliseconds.
5. Pipe state changes make a watched read end ready; a completed inbound
   handshake makes a listener acceptable; or an outbound handshake becomes
   established or fails; or socket data/EOF makes a receive complete.
6. The reactor writes readiness output, or installs the accepted connection
   and optional peer address, then sends the final seccomp response.
7. The kernel resumes the guest thread in the original syscall.

## Run and Verify

```sh
cargo test --test syscalls stage14_io_pending_reactor_prevents_worker_starvation -- --nocapture
cargo test --test syscalls stage14_accept_pending_reactor_prevents_worker_starvation -- --nocapture
cargo test --test syscalls stage14_connect_pending_reactor_prevents_worker_starvation -- --nocapture
cargo test --test syscalls stage14_recv_pending_reactor_prevents_worker_starvation -- --nocapture
cargo test --test syscalls stage4_pollables_and_proc -- --nocapture
cargo test --test syscalls stage4_epoll_echo_concurrent_connections -- --nocapture
cargo test --test syscalls http_get_through_tap_without_sudo -- --nocapture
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

cc -static -O2 -pthread -o /tmp/accept-pending-reactor \
  tests/programs/accept_pending_reactor.c
strace -f -e trace=accept,clock_gettime \
  /tmp/accept-pending-reactor 127.0.0.1 28140

cc -static -O2 -pthread -o /tmp/connect-pending-reactor \
  tests/programs/connect_pending_reactor.c
# Hold the selected destination ports with a temporary firewall rule, then:
strace -f -e trace=connect,clock_gettime \
  /tmp/connect-pending-reactor 127.0.0.1 35100

cc -static -O2 -pthread -o /tmp/recv-pending-reactor \
  tests/programs/recv_pending_reactor.c
strace -f -e trace=read,recvfrom,recvmsg,clock_gettime \
  /tmp/recv-pending-reactor 127.0.0.1 47100
```

## Known Limitations and Divergences

- Readiness is sampled every two milliseconds instead of being woken directly
  by descriptor wait queues.
- Blocking pipe reads/writes, socket send, and `rt_sigsuspend` can still
  occupy workers.
- `epoll_pwait`, `ppoll`, and `pselect6` still ignore their temporary signal
  masks, as documented in the syscall matrix.
- The pending list is scanned linearly; this stage targets worker
  availability, not high-cardinality event-loop performance.

**History:** [Stage 14 implementation](https://github.com/hustxiaoc/microvisor/commit/1c1cb70).
