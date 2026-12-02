# Stage 14 I/O Pending-Syscall Reactor Design

This note defines how Microvisor parks readiness waits without occupying a
syscall worker. The migrated operations are `poll(2)`, `ppoll(2)`,
`epoll_wait(2)`, `epoll_pwait(2)`, `select(2)`, `pselect6(2)`, `accept(2)`,
`accept4(2)`, blocking TCP `connect(2)`, and socket receive through `read(2)`,
`recvfrom(2)`, and `recvmsg(2)`.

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

Readiness wins over a simultaneously pending signal. If nothing is ready, a
deliverable signal returns `EINTR`; an expired deadline returns zero.

## Deliberate Scope

This stage migrates every implemented readiness-wait syscall plus blocking
TCP accept and connect, plus blocking socket receive. Blocking pipe reads,
pipe writes, socket send, and `rt_sigsuspend(2)` still occupy workers. They
require separate typed continuation state and should land as later,
independently verified Stage 14 increments.

The reactor uses bounded polling rather than event-driven wake registration.
That is intentionally simple and preserves the no-async-runtime constraint.
A future stage may add explicit wake commands from virtual descriptor state
changes without changing notification ownership.
