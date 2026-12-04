# Stage 15 — Unix Streams and Datagram Pairs

**Milestone:** twelve concurrent blocking reads on unnamed Unix stream pairs
remain parked while Avisor has at most eight syscall workers. An unrelated
trapped `clock_gettime(2)` completes before any reader is released. Native
Linux and Avisor then produce identical results for flags, socket
identity, full-duplex scalar and vectored I/O, readiness, descriptor sharing,
fork inheritance, EOF, and `EPIPE`. The same worker-availability invariant
holds for twelve concurrent accepts on an abstract Unix listener, while
pathname nodes, abstract names, accept flags, stat, and unlink match native
behavior. Twelve concurrent blocking receives on unnamed Unix datagram pairs
also remain parked without exhausting the worker pool, while native and
Avisor agree on packet atomicity, zero-length messages, truncation,
readiness, queue inspection, descriptor lifetime, and peer-close errors.
Pathname and abstract datagram sockets additionally preserve bound source
addresses, explicit and connected destinations, unlink behavior, abstract
name reuse, and twelve concurrent blocking named receives.
Unix stream and datagram `sendmsg`/`recvmsg` also transfer virtual descriptors
and sender credentials, preserve control truncation and close-on-exec, and
park twelve ancillary-capable receives without exhausting syscall workers.

## Concepts Learned

**Unix stream sockets are kernel-local transports.** They do not require an
IP stack or a host-socket proxy. A user-space kernel can represent each
direction as a byte queue and retain all payload handling inside the Sentry.

**Full duplex means two independent lifetimes.** One endpoint reads from one
queue and writes to another. Closing an endpoint closes its local reader and
writer, which become peer `EPIPE` and EOF conditions independently.

**Open descriptions, not descriptor numbers, own endpoint lifetime.** `dup`
and `fork` preserve the endpoint through shared `Arc` ownership. Closing one
descriptor must not disconnect the pair while another descriptor still names
the same open description.

**Readiness includes terminal conditions.** EOF makes a stream readable even
when no bytes remain. A closed peer reader creates an error condition rather
than writable capacity. Poll and epoll must expose those states so event loops
do not sleep forever.

**A pending syscall must retain endpoint identity.** An fd number can be
closed and reused while a seccomp notification is pending. Reactor retries
must compare the current endpoint with the captured endpoint before touching
queue state.

**Filesystem names and transport state have different owners.** A future
pathname Unix socket belongs in the virtual VFS for lookup, but its listener,
connections, and payload queues still belong in the Sentry. The Gofer must
never become a Unix-socket data proxy.

**Datagrams are messages, not short streams.** Each send either queues its
entire packet or makes no progress. Each receive removes exactly one packet,
including a zero-length packet, and discards any tail that did not fit in the
guest buffer.

**Copy faults must not destroy messages.** The Sentry snapshots the first
packet and copies it to guest memory before removing it from the queue. This
preserves retry behavior when a receive fails with `EFAULT`.

**Descriptor passing transfers open descriptions, not integers.** The sender's
fd number is meaningful only in its own table. `SCM_RIGHTS` therefore clones
the virtual slot at send time and allocates a new lowest-free number in the
receiver, preserving the underlying shared object.

**Ancillary receive is transactional.** Rights are installed only as part of
message completion. If control-buffer or header output faults, the installed
slots are rolled back and the queued message remains available.

## What Was Built

- Added the x86-64 `socketpair(2)` syscall number and the `AF_UNIX` ABI value.
- Added a Sentry-resident full-duplex endpoint with two cross-linked, bounded
  64 KiB queues.
- Added final-reference close behavior that exposes peer EOF and
  `SIGPIPE`/`EPIPE`.
- Added `FdEntry::UnixStream`, socket-mode `fstat(2)`, and `ESPIPE` for
  `lseek(2)`.
- Implemented `socketpair(AF_UNIX, SOCK_STREAM, 0, sv)` with
  `SOCK_NONBLOCK` and `SOCK_CLOEXEC`.
- Routed scalar and vectored reads and writes through Unix stream queue
  operations.
- Routed connected zero-flag `send(2)` and `recv(2)` through the same stream
  operations.
- Added typed pending Unix stream read and write continuations to the Stage 14
  reactor.
- Added copy-before-consume reads, copied-payload writes, partial stream
  writes, nonblocking `EAGAIN`, EOF, and `EPIPE`.
- Added poll, select, and epoll readiness for data, capacity, EOF, hangup, and
  peer-reader failure.
- Added unnamed `getsockname(2)` and `getpeername(2)`, plus
  `SO_TYPE` and `SO_ERROR`.
- Added a native-comparison fixture covering flags, socket identity,
  bidirectional scalar/vectored I/O, poll, epoll, dup, fork, EOF, `EPIPE`,
  and twelve simultaneous blocking readers.
- Recorded the pathname and abstract namespace ownership design without
  proxying payloads through the Gofer.
- Added standalone `AF_UNIX` `SOCK_STREAM` sockets with shared
  open-description state.
- Added normalized pathname and byte-exact abstract binding registries.
- Implemented Unix stream `bind`, `listen`, `connect`, `accept`, and
  `accept4`.
- Added listener poll/epoll readiness and reused the Stage 14 pending accept
  continuation for empty listeners.
- Added pathname `S_IFSOCK` stat and unlink behavior, plus automatic abstract
  name removal after final close.
- Added named `getsockname`/`getpeername`, `FIONBIO`, `FIONREAD`, and accepted
  descriptor flags.
- Added `unix_named_stream.c`, covering pathname and abstract namespaces,
  names, stat/unlink, poll, accepted-fd flags, byte transport, ioctl behavior,
  name reuse, and twelve blocking accepts.
- Added `socketpair(AF_UNIX, SOCK_DGRAM, 0, sv)` with two cross-linked packet
  queues and a deterministic 64 KiB aggregate payload budget per direction.
- Added atomic scalar/vectored datagram sends, truncating receives with tail
  discard, zero-length packet support, copied send payloads, and
  copy-before-consume receives.
- Added typed pending Unix datagram read and write continuations to the Stage
  14 reactor, including fd identity revalidation and nonblocking `EAGAIN`.
- Added datagram poll/epoll readiness, `SO_TYPE`, `SO_ERROR`, unnamed
  socket names, socket-mode stat, `ESPIPE`, and first-packet `FIONREAD`.
- Added `unix_datagram_pair.c`, covering flags, identity, zero-length packets,
  truncation/discard, vectored I/O, ioctl, poll/epoll, dup lifetime,
  `ECONNREFUSED`, and twelve simultaneous blocking readers.
- Generalized each datagram endpoint to own one receive queue, an optional
  weak connected-peer queue, and local/peer names.
- Added pathname and abstract datagram `socket`, `bind`, `connect`, `sendto`,
  and `recvfrom`, including exact bound-source metadata and unnamed source
  length zero.
- Added copy-before-consume source-address output and captured destination
  queues for reactor-backed addressed sends, preventing unlink/rebind races.
- Added `unix_named_datagram.c`, covering pathname socket nodes, abstract
  senders, explicit and connected sends, source output, zero-length packets,
  unlink behavior, peer close, name reuse, and twelve blocking receivers.
- Added Unix stream/datagram `sendmsg` and `recvmsg` on the same pending
  continuations as scalar and vectored I/O.
- Added virtual `SCM_RIGHTS` with send-time slot cloning, receive-time
  lowest-free allocation, rollback on output faults, `MSG_CMSG_CLOEXEC`,
  `MSG_CTRUNC`, and dropped excess rights.
- Added `SCM_CREDENTIALS` and `SO_PASSCRED` using the sender's real
  pid/uid/gid, including explicit-credential validation.
- Added `unix_ancillary.c`, covering usable transferred pipe descriptors,
  descriptor close-on-exec, multi-right truncation, stream controls,
  credentials, option round-trips, and twelve blocking `recvmsg` calls.

## End-to-End Flow

1. The guest calls `socketpair(AF_UNIX, SOCK_STREAM, 0, sv)`.
2. The Sentry allocates two directional queues and two cross-linked endpoint
   objects, installs both fd slots, and copies their numbers to the guest.
3. A guest write copies its payload into Sentry memory and tries to enqueue it
   in the endpoint's outgoing queue.
4. A guest read tries to copy bytes from the endpoint's incoming queue to
   guest memory.
5. If an empty read or completely full write would block, the syscall worker
   transfers a typed continuation and seccomp notification to the reactor.
6. The worker immediately returns to the bounded pool while the guest thread
   remains blocked in seccomp.
7. The original reactor revalidated descriptor identity and retried queue
   progress every two milliseconds. Stage 25 now retries after explicit
   readiness-generation changes.
8. Data, capacity, peer closure, fd replacement, or signal interruption
   completes the operation and sends exactly one seccomp response.

For named streams, `bind` first resolves pathname addresses through the
virtual VFS or preserves an abstract byte key. `connect` looks up the Sentry
listener, creates the same two-queue endpoint pair, and queues the server
endpoint. `accept` installs that endpoint immediately or transfers the
notification to the reactor until a client arrives.

For unnamed datagrams, `socketpair` instead cross-links two packet queues. A
send copies one complete packet into Sentry memory and either enqueues all of
it or waits. A receive snapshots one complete packet, copies only the guest
buffer's capacity, then discards the complete queued packet. Empty blocking
receives and capacity-blocked atomic sends use dedicated reactor
continuations, so they do not occupy syscall workers.

## Run and Verify

Focused native comparison and sandbox regression:

```sh
cargo test --test syscalls stage15_unix_socketpair_stream_semantics -- --nocapture
cargo test --test syscalls stage15_named_unix_stream_semantics -- --nocapture
cargo test --test syscalls stage15_unix_datagram_pair_semantics -- --nocapture
cargo test --test syscalls stage15_named_unix_datagram_semantics -- --nocapture
cargo test --test syscalls stage15_unix_ancillary_semantics -- --nocapture
```

Strict standalone fixture:

```sh
cc -static -O2 -pthread -Wall -Wextra -Werror \
  -o /tmp/unix-socketpair tests/programs/unix_socketpair.c
/tmp/unix-socketpair

cc -static -O2 -pthread -Wall -Wextra -Werror \
  -o /tmp/unix-named-stream tests/programs/unix_named_stream.c
/tmp/unix-named-stream

cc -static -O2 -pthread -Wall -Wextra -Werror \
  -o /tmp/unix-datagram-pair tests/programs/unix_datagram_pair.c
/tmp/unix-datagram-pair

cc -static -O2 -pthread -Wall -Wextra -Werror \
  -o /tmp/unix-named-datagram tests/programs/unix_named_datagram.c
/tmp/unix-named-datagram

cc -static -O2 -pthread -Wall -Wextra -Werror \
  -o /tmp/unix-ancillary tests/programs/unix_ancillary.c
/tmp/unix-ancillary
```

Trace the native reference behavior:

```sh
strace -f \
  -e trace=socketpair,fcntl,getsockopt,getsockname,getpeername,read,readv,write,writev,sendto,recvfrom,poll,epoll_wait,dup,clone,clock_gettime \
  /tmp/unix-socketpair
```

Full repository validation:

```sh
cargo build --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace -- --test-threads=1
```

## Known Limitations and Divergences

- Datagram disconnect through `connect(AF_UNSPEC)` and all sequenced-packet
  Unix sockets remain unavailable.
- Ancillary types other than `SCM_RIGHTS` and `SCM_CREDENTIALS` are refused.
- Credentials expose the Sentry's virtual pid/uid/gid, matching the Stage 17
  credential model and Stage 19 PID namespace.
- `shutdown(2)` cannot half-close a Unix stream endpoint yet.
- A full listen queue returns `EAGAIN`; native blocking connect would wait for
  backlog capacity.
- Pathname socket nodes support lookup, stat, and unlink but not rename,
  hard links, chmod/chown, or directory enumeration.
- Each direction has a fixed 64 KiB queue instead of Linux's tunable,
  autotuned socket buffers. Datagram capacity counts payload bytes rather
  than Linux's complete socket-memory accounting.
- Stage 15 readiness was sampled by the Stage 14 reactor every two
  milliseconds rather than through registered wait queues. Stage 25
  supersedes the fixed scan with a sandbox-wide readiness generation; it
  still does not provide per-endpoint waiter queues.
- Connected `send` and `recv` currently require zero flags; unsupported flag
  forms return `EOPNOTSUPP`.

**History:** [stage completion](https://github.com/provon/avisor/commit/b3c5df7).
