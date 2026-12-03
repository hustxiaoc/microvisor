# Stage 15 Unix Socket Design

This note defines Microvisor's Unix-domain model: connected unnamed stream and
datagram pairs created by `socketpair(2)`, pathname and abstract stream
listeners, and named datagram endpoints created through `socket(2)`,
`bind(2)`, `listen(2)`, `connect(2)`, and `accept(2)`.

## Native Linux and gVisor

Linux implements Unix sockets in `net/unix/af_unix.c`. Unlike Internet
sockets, their payload never needs IP routing: a connected stream endpoint
queues bytes directly for its peer. `socketpair(2)` creates both connected
endpoints atomically, so unnamed pairs need neither a filesystem name nor the
`bind(2)`, `listen(2)`, `connect(2)`, and `accept(2)` handshake.

Each stream direction has independent state. Closing the final writer for one
direction lets its peer drain queued bytes and then observe EOF. Closing the
final reader makes future peer writes raise `SIGPIPE` and fail with `EPIPE`.
Duplicated descriptors and descriptors inherited across `fork(2)` share the
same open file description, so an endpoint remains open until its final shared
reference disappears.

gVisor models these resources inside the Sentry under
[`pkg/sentry/socket/unix`](https://github.com/google/gvisor/tree/master/pkg/sentry/socket/unix)
and
[`pkg/sentry/socket/unix/transport`](https://github.com/google/gvisor/tree/master/pkg/sentry/socket/unix/transport).
Its VFS resolves pathname socket names, while transport endpoints and payload
queues remain Sentry objects.

Datagram sockets preserve message boundaries. One successful send enqueues
exactly one packet, and one receive consumes exactly one packet. When the
receive buffer is shorter than that packet, Linux copies the prefix and
discards the unread tail. A zero-length packet is still a real queued message,
so it must remain distinguishable from an empty receive queue.

## Microvisor Endpoint Model

`UnixStreamEndpoint::pair` creates two bounded byte queues, one for each
direction. Each endpoint holds:

- an incoming queue written by its peer;
- an outgoing queue read by its peer.

The queues are protected independently and have a fixed 64 KiB capacity.
Linux autotunes Unix socket buffers and exposes richer accounting; the fixed
capacity is a deliberate teaching simplification that makes backpressure and
readiness explicit.

An fd table entry owns an `Arc<UnixStreamEndpoint>`. Descriptor duplication
and process-state cloning copy the `Arc`, preserving open-description lifetime
without special-case close bookkeeping. Dropping the final endpoint reference
marks its incoming reader and outgoing writer closed. Those two state changes
produce peer `EPIPE` and EOF respectively.

Payload bytes never leave the Sentry. In particular, the Sentry does not ask
the Gofer to transport data and does not create a host `AF_UNIX` socket.

## Unnamed Datagram Model

Every `UnixDatagramEndpoint` owns one receive queue of complete packets.
`socketpair(2)` cross-connects two endpoints by storing weak references to
the peer queues. Named sockets use the same endpoint type: `bind(2)` registers
the receive endpoint, and `connect(2)` records a default destination queue.
A queue has a deterministic 64 KiB aggregate payload budget. This differs
from Linux socket-memory accounting but keeps the teaching model bounded and
makes atomic backpressure observable.

A datagram send succeeds only when the complete packet fits. It never exposes
a partial count. If the queue lacks capacity, a blocking send moves to the
pending-syscall reactor and a nonblocking send returns `EAGAIN`. A packet
larger than the complete teaching queue returns `EMSGSIZE`.

A receive snapshots only the first packet, copies its prefix to guest memory,
and removes the complete packet only after the copy succeeds. This
copy-before-consume order means `EFAULT` leaves the message queued. Successful
short receives discard the unread tail, matching native `SOCK_DGRAM`
semantics. Zero-length packets remain queue entries even though consuming one
returns zero.

Each queued packet also records the sender's bound `sun_path` bytes.
`recvfrom(2)` returns that exact pathname or abstract address. An unbound
sender remains unnamed and produces source length zero, matching native
Linux. Source-address and payload copies both finish before queue removal.

Explicit `sendto(2)` resolves a pathname or abstract binding once. If the
destination queue is full, the pending continuation retains that exact queue;
unlinking and rebinding the name cannot redirect the blocked send. Connected
`send(2)` uses the endpoint's weak default-peer reference, so closing the
peer produces `ECONNREFUSED` without artificially retaining it.

## Message and Ancillary Model

Unix `sendmsg(2)` gathers iovecs before suspension and parses aligned x86-64
`cmsghdr` records. Datagram controls live directly on one packet. Stream
controls are stored separately with the byte offset of their first associated
payload byte, because stream reads may split or combine writes.

`SCM_RIGHTS` never transports host descriptor numbers. The sender resolves
each guest fd to a clone of its virtual `FdSlot` while holding the sender fd
table lock. The queued message therefore owns the same open-description
references that `dup(2)` or `fork(2)` would share. Sender close after
`sendmsg(2)` does not invalidate the queued rights.

On `recvmsg(2)`, Microvisor installs only the rights that fit in the control
buffer, choosing the lowest free virtual fd numbers. `MSG_CMSG_CLOEXEC` sets
the descriptor flag on those new slots. Excess rights are dropped and
`MSG_CTRUNC` is reported. Installation is transactional with guest-memory
output: if writing the control bytes or updated `msghdr` faults, all newly
installed slots are removed and the message remains queued.

Every queued Unix message snapshots the sender's real thread-group id, uid,
and gid. A receiver with `SO_PASSCRED` gets that identity as
`SCM_CREDENTIALS`. This is intentionally the host identity because Microvisor
does not create pid or user namespaces. Explicit credentials on send are
accepted only when all three values match the sender, which is the
unprivileged Linux rule.

Plain `read(2)` may consume a stream byte carrying ancillary metadata; in that
case the metadata is discarded, matching Linux's requirement that callers use
`recvmsg(2)` to receive control records.

The final endpoint close marks its incoming reader and outgoing writer closed.
Unlike a stream, peer close does not turn an empty datagram queue into EOF: a
blocking receive still waits and a nonblocking receive returns `EAGAIN`. A
subsequent send to the closed peer returns `ECONNREFUSED`, matching the native
behavior exercised by the Stage 15 fixture.

## Syscall and Readiness Semantics

`socketpair(AF_UNIX, SOCK_STREAM, 0, sv)` allocates both endpoints and fd
slots before copying the two fd numbers to guest memory. If that copy fails,
both slots are removed. `SOCK_NONBLOCK` becomes the shared status flag on
both open descriptions, and `SOCK_CLOEXEC` becomes a descriptor flag on both
slots.

Scalar and vectored `read(2)` and `recv(2)` use one input snapshot:

- queued bytes are copied to guest memory before being removed;
- an empty queue with a live peer writer remains pending or returns `EAGAIN`;
- an empty queue with a closed peer writer returns zero.

Scalar and vectored `write(2)` and `send(2)` copy guest payload before a wait:

- any positive enqueue completes immediately with a stream partial count;
- a completely full queue remains pending or returns `EAGAIN`;
- a closed peer reader raises virtual `SIGPIPE` and returns `EPIPE`.

The Stage 14 pending-syscall reactor owns blocking retries. Every retry
revalidates that the fd still refers to the exact endpoint captured by the
continuation, preventing `close(2)` plus descriptor reuse from completing an
operation against an unrelated socket.

Readiness follows the same queue state:

- `POLLIN` when data is queued or peer writer closure makes EOF observable;
- `POLLOUT` when the peer reader exists and outgoing capacity remains;
- `POLLHUP` when the peer writer has closed;
- `POLLERR` when the peer reader has closed.

The shared readiness helper also feeds `select(2)` and `epoll(7)`.

Datagram readiness is packet-oriented:

- `POLLIN` means at least one complete packet is queued;
- `POLLOUT` means the outgoing queue has payload capacity, including after
  peer close as observed on native Linux;
- no partially fitting packet is promised writable merely because some
  capacity remains—the actual send still preserves atomicity.

`FIONREAD` reports the first queued packet's complete length rather than the
aggregate queue size.

## Named-Socket Boundary

The implemented ownership split is:

1. The sandbox-wide Sentry registry maps normalized VFS pathnames and
   byte-exact abstract names to Unix socket open descriptions.
2. Pathname entries act as minimal virtual socket nodes: `stat(2)` reports
   `S_IFSOCK`, and the name persists after close until `unlink(2)`.
3. Abstract names preserve all bytes after their leading NUL and disappear
   when the bound open description loses its final reference.
4. Both forms resolve to Sentry listener objects, never host socket paths.
5. Unlinking a pathname removes future lookup while existing listeners and
   connected endpoints remain alive.

This design preserves the inviolable Sentry/Gofer separation: the Gofer is
the host-filesystem agent, while socket identity, connection queues, and data
remain virtual kernel resources.

`connect(2)` creates a pair of cross-linked stream endpoints and appends the
server endpoint to the listener queue. `accept(2)` removes one queued endpoint
and installs it as a connected fd. The same Stage 14 continuation used for TCP
accept parks empty Unix listeners without consuming a syscall worker.

The registry is intentionally a small overlay rather than a new general VFS
inode implementation. Consequently pathname socket nodes participate in
lookup, stat, and unlink, but rename, hard-link, chmod/chown, directory
enumeration, and persistence across a Microvisor restart remain unsupported.

## Deliberate Scope

This stage supports unnamed, pathname, and abstract streams plus unnamed and
named datagrams. It does not implement:

- Linux's `AF_UNSPEC` datagram disconnect operation or any `SOCK_SEQPACKET`;
- half-close through `shutdown(2)`;
- ancillary types other than `SCM_RIGHTS` and `SCM_CREDENTIALS`;
- forged credentials or pid/user namespace translation;
- blocking connect waits when the listener backlog is full;
- full VFS mutation and directory-enumeration semantics for pathname nodes;
- Linux socket-buffer tuning or exact capacity accounting.

These omissions are explicit rather than host-proxied fallbacks.
