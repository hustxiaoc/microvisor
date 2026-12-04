# Stage 14 — I/O Pending-Syscall Reactor

**Milestone:** sixteen concurrent readiness waits, distributed across
`poll(2)`, `epoll_wait(2)`, `select(2)`, and `pselect6(2)`, coexist without
exhausting the maximum eight-worker syscall pool. An unrelated trapped
`clock_gettime(2)` completes before the waits are made ready. The same
invariant holds for sixteen concurrent blocking `accept(2)` or `connect(2)`
calls and sixteen mixed socket `read(2)`, `recvfrom(2)`, and `recvmsg(2)`
calls or mixed socket `write(2)`, `send(2)`, and `sendmsg(2)` calls. Sixteen
empty-pipe readers and sixteen full-pipe writers also coexist without
occupying syscall workers across both scalar and vectored APIs. The same is
true for a mixed set of eventfd reads, eventfd overflow writes, timerfd reads,
and signalfd reads across their native-supported scalar and vectored layouts.
Twelve simultaneous process-level `rt_sigsuspend(2)` calls also remain
pending without occupying workers.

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
response. `PendingSend` follows the same ownership transfer.

**Deferred output and deferred input need different snapshots.** Receive
continuations retain validated output locations and write only at completion.
Send continuations instead copy payload and destination metadata before
suspension, so later guest mutations cannot change the in-flight syscall.

**Pipe atomicity is part of readiness.** A pipe can have free space without
being writable for a small atomic request. A `PIPE_BUF` write waits for its
whole payload to fit, while a larger write may commit a prefix and retain that
progress across later reactor snapshots. For `writev`, the aggregate iovec
length determines which rule applies.

**Copy before consume applies to counters and signals too.** Eventfd values,
timerfd expirations, and signalfd pending bits remain available until their
result has been copied to guest memory. A bad output pointer must not lose a
counter value, timer expiration, or signal.

**Temporary process state needs cancellation cleanup.** `rt_sigsuspend`
installs its temporary mask before waiting. A continuation that disappears
because registration failed, its task died, its notification became invalid,
or the reactor shut down must restore the old mask even though no syscall
answer will be sent.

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
- Added nonblocking TCP and UDP send snapshots. TCP completes after any
  positive partial enqueue; UDP either enqueues the complete datagram or
  remains pending.
- Added `PendingSend` for socket-backed `write`, `sendto`, and `sendmsg`.
  Payload and destination metadata are copied before suspension, and every
  retry revalidates the fd, socket kind, and smoltcp handle.
- Preserved immediate `EAGAIN` for `O_NONBLOCK` and `MSG_DONTWAIT`,
  `EISCONN` for TCP with a destination, connected-UDP destination lookup,
  signal interruption, and the supervisor's explicit 16 MiB copy limit.
- Added `send_pending_reactor.c`, which fills sixteen TCP send paths, blocks
  threads across all three send APIs, proves worker availability, and then
  verifies every continuation resumes when the host drains the connections.
- Added `PendingPipeRead` for virtual-pipe `read` and `readv`. It revalidates
  the exact endpoint, retains a flat or copied-iovec output plan, preserves
  empty-pipe blocking and nonblocking `EAGAIN`, and completes with data or
  EOF without consuming bytes that were not copied to guest memory.
- Added `PendingPipeWrite` for virtual-pipe `write` and `writev`. It copies
  input before suspension, applies 4096-byte `PIPE_BUF` atomicity to aggregate
  vectored length, retains partial progress for larger writes, and preserves
  `SIGPIPE`/`EPIPE`.
- Added `pipe_pending_reactor.c`, which blocks sixteen empty-pipe readers and
  sixteen full-pipe writers, proves unrelated syscall progress, wakes every
  operation across scalar and vectored APIs, and compares nonblocking, EOF,
  `EPIPE`, and aggregate atomic-write behavior with native Linux.
- Added `PendingPollableRead` for eventfd, timerfd, and signalfd reads. It
  revalidates exact descriptor state and consumes counters, expirations, or
  pending bits only after a successful guest-memory write.
- Added `PendingEventFdWrite` for additions that would overflow the current
  counter, preserving immediate `EAGAIN` for nonblocking descriptors.
- Added `pollable_pending_reactor.c`, which parks four operations from each
  pollable class, proves unrelated syscall progress, then releases eventfd
  readers/writers, arms timerfds, and queues blocked signalfd signals. It
  compares eventfd scatter-read behavior, timerfd/signalfd first-iovec record
  rules, zero-iovec success, and nonempty eventfd `writev` refusal against
  native Linux.
- Added `PendingSignalSuspend`, which polls deliverable signals without a
  worker and restores the old mask on delivery or every non-delivery removal
  path.
- Added `sigsuspend_pending_reactor.c`, which parks twelve child processes,
  proves unrelated syscall progress, wakes each with SIGUSR1, and verifies
  the old blocked mask was restored.

## End-to-End Flow

1. A guest thread enters a poll-family readiness wait, blocking accept, or
   blocking connect, waits on an empty socket or pipe receive queue, or
   encounters a full socket or pipe transmit buffer.
2. A syscall worker validates the request and computes a zero-time readiness
   snapshot.
3. If no fd is ready and the timeout is nonzero, the worker registers a typed
   continuation with the reactor and returns to the worker pool.
4. The original Stage 14 reactor checked notification validity and
   recomputed readiness every two milliseconds. Stage 25 now performs this
   step only after an explicit state transition, host-fd readiness, or the
   nearest known deadline.
5. Pipe state changes make a watched read end ready; a completed inbound
   handshake makes a listener acceptable; or an outbound handshake becomes
   established or fails; socket data/EOF makes a receive complete; or peer
   progress creates transmit-buffer capacity.
6. The reactor writes readiness output, installs the accepted connection and
   optional peer address, or enqueues copied send data, then sends the final
   seccomp response.
7. The kernel resumes the guest thread in the original syscall.

## Run and Verify

```sh
cargo test --test syscalls stage14_io_pending_reactor_prevents_worker_starvation -- --nocapture
cargo test --test syscalls stage14_accept_pending_reactor_prevents_worker_starvation -- --nocapture
cargo test --test syscalls stage14_connect_pending_reactor_prevents_worker_starvation -- --nocapture
cargo test --test syscalls stage14_recv_pending_reactor_prevents_worker_starvation -- --nocapture
cargo test --test syscalls stage14_send_pending_reactor_prevents_worker_starvation -- --nocapture
cargo test --test syscalls stage14_pipe_pending_reactor_prevents_worker_starvation -- --nocapture
cargo test --test syscalls stage14_pollable_pending_reactor_prevents_worker_starvation -- --nocapture
cargo test --test syscalls stage14_sigsuspend_pending_reactor_prevents_worker_starvation -- --nocapture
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

cc -static -O2 -pthread -o /tmp/send-pending-reactor \
  tests/programs/send_pending_reactor.c
strace -f -e trace=write,sendto,sendmsg,clock_gettime \
  /tmp/send-pending-reactor 127.0.0.1 48100

cc -static -O2 -pthread -o /tmp/pipe-pending-reactor \
  tests/programs/pipe_pending_reactor.c
strace -f -e trace=pipe2,read,write,fcntl,clock_gettime \
  /tmp/pipe-pending-reactor

cc -static -O2 -pthread -o /tmp/pollable-pending-reactor \
  tests/programs/pollable_pending_reactor.c
strace -f -e trace=eventfd2,timerfd_create,timerfd_settime,signalfd4,read,write,kill,clock_gettime \
  /tmp/pollable-pending-reactor

cc -static -O2 -o /tmp/sigsuspend-pending-reactor \
  tests/programs/sigsuspend_pending_reactor.c
strace -f -e trace=rt_sigsuspend,kill,clock_gettime \
  /tmp/sigsuspend-pending-reactor
```

## Known Limitations and Divergences

- Stage 14 sampled readiness every two milliseconds instead of being woken
  directly by descriptor wait queues. Stage 25 supersedes this limitation
  with event-driven reactor wakeups.
- Signal masks remain process-wide in Avisor's teaching model, while
  native Linux maintains one mask per thread.
- Pipe `writev` payloads above the supervisor's 16 MiB guest-memory copy cap
  return `EINVAL`.
- Send payloads above the supervisor's 16 MiB guest-memory copy cap return
  `EINVAL`; Linux can accept larger TCP requests subject to `MAX_RW_COUNT`.
- `epoll_pwait`, `ppoll`, and `pselect6` still ignore their temporary signal
  masks, as documented in the syscall matrix.
- The pending list is scanned linearly; this stage targets worker
  availability, not high-cardinality event-loop performance.

**History:** [initial reactor](https://github.com/provon/avisor/commit/1c1cb70),
[readiness migration](https://github.com/provon/avisor/commit/e8175d0),
[socket wait migration](https://github.com/provon/avisor/commit/44b70ce),
and [stage completion](https://github.com/provon/avisor/commit/8c766c2).
