# Stage 14 I/O Pending-Syscall Reactor Design

This note defines how Avisor parks readiness waits without occupying a
syscall worker. The migrated operations are `poll(2)`, `ppoll(2)`,
`epoll_wait(2)`, `epoll_pwait(2)`, `select(2)`, `pselect6(2)`, `accept(2)`,
`accept4(2)`, blocking TCP `connect(2)`, and socket receive through `read(2)`,
`recvfrom(2)`, and `recvmsg(2)`, plus socket send through `write(2)`,
`sendto(2)`, and `sendmsg(2)`, and virtual-pipe `read(2)`, `readv(2)`,
`write(2)`, and `writev(2)`, plus blocking eventfd, timerfd, and signalfd I/O,
and `rt_sigsuspend(2)`.

## Native Linux and gVisor

Linux readiness syscalls register the calling task on wait queues owned by the
watched file descriptions. If no descriptor is ready, the scheduler blocks
the task. A descriptor state change, timeout, or signal wakes the task, which
rechecks readiness before returning.

gVisor follows the same model through
[`pkg/waiter`](https://github.com/google/gvisor/tree/master/pkg/waiter).
Files expose readiness and event registration, while the task-blocking layer
waits for notifications and then retries the syscall operation.

## Avisor Model

Seccomp user notification already blocks the guest thread until the Sentry
answers its notification. Avisor therefore uses the notification ID as a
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

`accept` continuations retain the task, listener fd, optional peer-address
pointers, and `accept4` flags. Each snapshot revalidates that the fd still
names the same kind of listening socket and drives smoltcp once. When the
handshake is established, the fd-table lock remains held through the
netstack handoff: the connected smoltcp socket moves to a new fd and a fresh
listener replaces it atomically with respect to virtual `close` and `dup2`.
This avoids consuming a connection after another guest thread has replaced
the listener descriptor. A nonblocking listener still returns `EAGAIN`
immediately. `accept4(SOCK_NONBLOCK)` instead marks only the accepted fd,
matching Linux.

`connect` starts the smoltcp TCP handshake exactly once in the syscall
worker. A blocking request records the original fd, socket handle, and
20-second deadline in `PendingConnect`; a nonblocking request keeps the
existing immediate `EINPROGRESS` behavior. Reactor snapshots revalidate that
the fd still names the same connecting socket before calling
`tcp_connect_status`. Success moves the virtual socket to `Connected`; peer
failure returns the netstack errno. A virtual signal returns `EINTR` while
leaving the handshake in progress, and expiry aborts the toy handshake and
returns `ETIMEDOUT`.

`PendingRecv` retains the original fd and smoltcp handle plus a copied output
plan. Flat `read`/`recvfrom` operations retain one data pointer and optional
source-address pointers. `recvmsg` imports and validates its iovec array
before suspension, so the reactor never depends on mutable guest metadata to
find payload buffers. Each snapshot revalidates the fd/handle pair, performs
one nonblocking TCP or UDP receive, and writes guest memory only after data,
TCP EOF, or an error completes the syscall. TCP EOF returns zero; UDP consumes
one whole datagram even when the payload capacity is zero. `O_NONBLOCK` and
`MSG_DONTWAIT` preserve immediate `EAGAIN`.

`PendingSend` retains the original fd and smoltcp handle, the socket kind,
the resolved UDP destination, and a private copy of the payload. `sendmsg`
imports and validates its iovec array before copying each segment. Copying
before suspension is necessary because another guest thread may mutate the
original buffers while seccomp keeps only the sender blocked. Every snapshot
revalidates the fd, socket kind, and handle while following the existing
fd-table-then-netstack lock order.

TCP snapshots complete after any positive enqueue, preserving Linux partial
write behavior; only a completely full transmit buffer becomes pending. UDP
snapshots remain atomic: a full datagram queue consumes no payload and the
continuation retries the whole copied datagram. An explicit `sendto`
destination on TCP returns `EISCONN`, while UDP uses that destination or its
connected peer. `O_NONBLOCK` and `MSG_DONTWAIT` return immediate `EAGAIN`.
The supervisor rejects payload copies above its defensive 16 MiB guest-memory
transfer cap with `EINVAL` rather than silently truncating a TCP write or UDP
datagram.

`PendingPipeRead` retains the exact pipe endpoint, fd, and a copied output
plan. Direct reads retain one guest range; `readv` imports and validates the
iovec array before suspension. Each snapshot verifies that the fd still names
that endpoint. Buffered bytes complete before signal interruption, and all
closed writers produce EOF. Guest memory is written before bytes are removed
from the queue. A later-iovec fault after progress returns the scattered byte
count and consumes only those bytes.

`PendingPipeWrite` copies the payload before suspension and retains both the
exact endpoint and committed-byte offset. Writes no larger than Linux
`PIPE_BUF` (4096 bytes on x86_64) wait until the entire payload fits and then
commit atomically. Larger writes consume available capacity and retain
progress across reactor snapshots. If a signal, reader closure, or fd
replacement occurs after progress, the committed partial byte count wins.
With no progress, reader closure preserves `SIGPIPE`/`EPIPE`, and
`O_NONBLOCK` preserves immediate `EAGAIN`. `writev` copies and concatenates
its iovecs before suspension, so aggregate length controls `PIPE_BUF`
atomicity. Aggregate payloads above the supervisor's 16 MiB copy cap return
`EINVAL`.

`PendingPollableRead` retains the exact eventfd, timerfd, or signalfd state
object, fd, and guest output pointer. Each retry revalidates descriptor
identity. Eventfd reads preserve `EFD_SEMAPHORE`; timerfd reads lazily credit
elapsed expirations; signalfd reads select one pending signal covered by the
current descriptor mask. All three write guest output before consuming the
counter, expiration count, or pending signal bit, so `EFAULT` leaves the
descriptor readable.

`PendingEventFdWrite` retains the exact eventfd state and copied 64-bit
addition. It remains pending while the addition would exceed
`UINT64_MAX - 1`, then commits atomically after a reader creates capacity.
`u64::MAX` remains `EINVAL`, while `O_NONBLOCK` returns immediate `EAGAIN`.
For all pollable continuations, descriptor readiness wins over a simultaneously
deliverable signal. A signal selected by signalfd is blocked by definition and
therefore acts as readiness rather than interrupting the read.

Vectored pollable reads copy iovec metadata before suspension. Native Linux
permits an eventfd's eight-byte result to scatter across iovecs. Timerfd and
signalfd instead require their complete eight-byte or 128-byte fixed record in
the first iovec; a shorter first iovec returns `EINVAL` even when later iovecs
provide enough aggregate capacity. Eventfd has no vectored write operation, so
nonempty `writev` returns native `EINVAL` rather than entering the reactor.
As required by `readv(2)`/`writev(2)`, a zero iovec count returns zero before
fixed-record validation.

`PendingSignalSuspend` retains the task and old signal mask after installing
the temporary `rt_sigsuspend` mask. Reactor snapshots synthesize virtual
SIGCHLD from the host zombie list and complete only when a signal is
deliverable under the temporary mask. Delivery records the old mask in
`suspend_restore`, stages the handler through the normal answer path, and
returns `EINTR`. Its cleanup guard restores the old mask if reactor
registration fails, the notification becomes invalid, the task is canceled,
or the reactor shuts down before delivery.

Readiness wins over a simultaneously pending signal. If nothing is ready, a
deliverable signal returns `EINTR`; an expired deadline returns zero.

## Deliberate Scope

This stage migrates every implemented readiness-wait syscall plus blocking
TCP accept and connect, blocking socket receive and send, direct and vectored
virtual-pipe reads and writes, supported direct and vectored pollable-fd I/O,
and `rt_sigsuspend(2)`. Native-invalid pollable vectored layouts return
immediate `EINVAL`; they do not require continuations.

This stage originally used bounded polling rather than event-driven wake
registration. Stage 25 supersedes that scheduling mechanism with readiness
generations, nearest-deadline sleeps, netstack progress events, and host-fd
`AsyncFd` waits without changing notification ownership. See
[`stage-25-event-driven-reactor.md`](stage-25-event-driven-reactor.md).
