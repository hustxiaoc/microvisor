# Stage 25 Design: Event-Driven Reactor Wakeups

## Native Linux Model

Linux does not repeatedly scan every blocked syscall to discover readiness.
Objects that can block expose wait queues. A syscall such as `poll(2)`,
`epoll_wait(2)`, a pipe `read(2)`, or a socket `recvmsg(2)` registers the
current task with the relevant queue and sleeps. A state transition such as a
pipe write, socket packet arrival, signal enqueue, or timer expiry wakes the
registered task. Deadline-bearing waits are also attached to kernel timers, so
timeout expiry is an event rather than a fixed-rate scan.

This model has two properties that Stage 25 needs:

1. readiness is always recomputed after wakeup because the event may be stale
   or another waiter may have consumed the resource; and
2. the transition from "not ready" to "asleep" cannot lose a wakeup that races
   with registration.

## gVisor Model

gVisor represents this contract with `pkg/waiter`. Waitable objects own a
`waiter.Queue`; blocking operations register an `Entry` for the event mask
they need, check readiness, and block on the entry's channel. Producers call
`Notify(mask)` when their state changes. Timers and the network stack feed the
same task-blocking machinery without periodically walking every blocked
syscall.

Avisor deliberately keeps a coarser first implementation. It has one ordered
pending-syscall reactor rather than one asynchronous task per blocked syscall
and one waiter queue per object. This preserves the exactly-once seccomp
notification ownership established in Stages 12 and 14 while removing the
two-millisecond scan.

## Avisor Model

### One generation for readiness-changing state

`ReactorWake` contains:

- an atomic, monotonically increasing generation; and
- a Tokio `Notify` used only to unpark the reactor.

Every completed syscall dispatch publishes a generation because handlers can
mutate virtual pipes, eventfds, timerfds, signal queues, Unix sockets, fd
tables, or Internet sockets. This intentionally broad publication boundary is
easy to audit: adding a new mutating handler cannot forget a private waiter
list. A publication does not complete any syscall. It only asks the single
reactor owner to recompute readiness in its established deterministic order.

The smoltcp pump publishes only when `Interface::poll` reports actual packet or
protocol progress. Its ten-millisecond protocol timer remains necessary for
TCP retransmission and delayed work, but an idle tick is not a reactor wake
and therefore cannot become a replacement periodic scan.

### Lost-wakeup protocol

For each pass the reactor:

1. loads the current generation with acquire ordering;
2. validates and polls every pending continuation;
3. computes its nearest known deadline and host-fd interests;
4. creates and enables the `Notify::notified()` future;
5. reloads the generation; and
6. parks only if the generation is unchanged.

Publishers mutate state before calling `publish()`, whose release increment
orders that mutation before the reactor's acquire load. Enabling the
notification future before the second generation check closes both races:

- a transition before `enable()` changes the generation, so the reactor loops;
- a transition after `enable()` stores a notification permit and wakes it.

Tokio `Notify` may coalesce multiple notifications, which is correct because
readiness is level-recomputed and the generation records that at least one
transition occurred.

### Deadlines

The reactor arms one Tokio sleep for the nearest deadline among:

- `nanosleep` and `clock_nanosleep`;
- `poll`, `ppoll`, `select`, `pselect6`, and epoll waits;
- blocking TCP connect's timeout;
- all timerfds reachable from live processes; and
- every process's `ITIMER_REAL`.

Timerfd and interval-timer deadlines are scanned sandbox-wide because a
poll-family continuation can observe a timerfd indirectly through an epoll
set. This scan happens only while rebuilding the next sleep after an event,
not at a fixed frequency. The pass credits any due timerfd before selecting
the next deadline; otherwise an expired timer unrelated to the current
continuation could contribute a zero-duration sleep forever. Interval-timer
signal generation remains in its existing owner.

### Host-backed descriptors

Virtual objects are covered by Sentry state-transition publications, but
inherited stdin/stdout/stderr and controlling terminals can become ready
without a guest syscall. Pending poll/select/epoll continuations expose their
host descriptor interests. The reactor duplicates each referenced descriptor
and registers the duplicate with Tokio `AsyncFd` for readable, writable, or
error readiness.

The duplicate gives each temporary registration independent ownership.
Cancellation drops the `AsyncFd` and closes only that duplicate; the
supervisor's original descriptor and open file description remain valid.
After a host readiness event the reactor discards all temporary registrations,
recomputes the pending operations, and constructs the next set.

### Completion, cancellation, and shutdown

The reactor remains the only component that sends a response for a registered
pending syscall. A completion removes the entry before responding and
publishes another generation because consuming data or producing capacity may
make a different continuation ready. Reaper cancellation and shutdown still
arrive over the reactor command channel, so they are ordered against
registration and completion exactly as before. Invalid seccomp notification
IDs are discarded without a response.

## Deliberate Divergences

- Avisor has one sandbox-wide generation instead of gVisor's per-object
  `waiter.Queue`. This may perform extra finite sweeps after unrelated syscall
  mutations, but it has no fixed-rate idle scanning and minimizes correctness
  risk for this learning stage.
- Host-fd registrations are rebuilt after every reactor wake rather than
  retained in a long-lived registration table. The number of inherited host
  descriptors is small, and explicit lifetime ownership is clearer.
- Signals still become visible at intercepted syscall boundaries; Avisor
  cannot asynchronously interrupt a guest spinning entirely in userspace.
- The netstack retains its own protocol timer. It publishes a reactor wake
  only when smoltcp reports progress, so the timer is not a pending-syscall
  polling fallback.

## Verification

- `tests/programs/event_driven_reactor.c` leaves a pipe read pending for
  250 milliseconds, lets an unrelated unread one-shot timerfd expire during
  that idle period, then makes the pipe ready with a write.
- `stage25_reactor_wakes_on_events_without_periodic_scanning` enables trace
  logging and groups `reactor sweep` markers by generation. The old
  two-millisecond loop would revisit one unchanged generation more than one
  hundred times; Stage 25 allows only a small bounded number caused by races
  around finite setup and completion events.
- The complete Stage 14 pending-reactor matrix checks that pipe, socket,
  poll-family, timer, eventfd, signalfd, and signal-suspend continuations
  still complete without starvation.
- Stage 24's wait-mask reactor regression verifies that event-driven signal
  wakeups preserve temporary-mask and exactly-once restoration semantics.
