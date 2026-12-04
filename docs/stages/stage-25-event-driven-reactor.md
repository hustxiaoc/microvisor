# Stage 25 — Event-Driven Reactor Wakeups

## Concepts Learned

Blocking Linux syscalls sleep on wait queues rather than asking the kernel to
scan every blocked task. Producers publish state transitions, consumers wake
and recompute readiness, and kernel timers provide deadline events. gVisor
expresses the same model through `pkg/waiter`: waitable resources register
event entries and notify interested tasks when readiness may have changed.

The difficult part is not the notification itself but avoiding the
lost-wakeup race. A state transition can occur after a readiness snapshot but
before the waiter actually parks. Stage 25 solves that race with an atomic
generation around a Tokio `Notify`: sample the generation, sweep, enable the
notification future, then check the generation again. A transition before
registration changes the generation; one after registration wakes the
future. Either way, the reactor cannot sleep through it.

## What Was Built

- `ReactorWake`, a sandbox-wide release/acquire generation counter and Tokio
  notification shared by dispatch, the netstack pump, and the reactor.
- Event publication after syscall dispatch and pending-syscall completion.
  This broad boundary covers virtual pipes, eventfds, timerfds, signals, Unix
  sockets, fd tables, and Internet sockets without fragile per-handler wake
  lists.
- A nearest-deadline one-shot sleep for pending sleep, poll, select, epoll,
  connect, timerfd, and `ITIMER_REAL` operations.
- Tokio `AsyncFd` registrations for inherited host descriptors referenced by
  pending poll/select/epoll waits, using owned duplicates for cancellation
  safety.
- Conditional netstack publication: the ten-millisecond smoltcp protocol
  timer remains, but it wakes the reactor only when `Interface::poll`
  reports actual progress.
- Trace markers carrying the observed generation, plus a quarter-second idle
  regression that distinguishes finite event wakeups from the former
  two-millisecond loop.

The reactor stays the single ordered owner of every deferred seccomp
notification. Stage 25 changes when it runs, not who may answer, so
completion, cancellation, invalid-ID handling, and shutdown retain their
exactly-once contract.

## End-to-End Walkthrough

Consider a guest blocked in `read(pipefd, buffer, size)`:

1. Dispatch snapshots the virtual pipe. It is empty with a writer still open,
   so the handler moves a typed continuation and notification ID into the
   reactor.
2. The reactor samples generation `G`, polls the new continuation, finds it
   blocked, enables its wake future, verifies the generation is still `G`,
   and parks. There is no periodic fallback timer.
3. Another guest thread calls `write(pipefd, data, size)`. Its dispatch
   mutates the Sentry-resident pipe and publishes generation `G + 1`.
4. The notification unparks the reactor. It snapshots the pipe again, copies
   bytes into guest memory, removes the continuation, and sends the one final
   seccomp response.
5. Completion publishes another generation because consuming pipe data may
   create capacity for a blocked writer. The guest reader resumes from its
   original syscall.

If the write raced between steps 2's snapshot and park, the post-registration
generation check sees `G + 1` and loops without sleeping. If the blocked
operation instead had a timeout, the nearest one-shot Tokio sleep would wake
the reactor at that deadline. If it watched a host terminal, `AsyncFd`
readiness would provide the wake.

## Run and Verify

Build and lint:

```bash
cargo build
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

Run the focused Stage 25 regression:

```bash
cargo test --test syscalls \
  stage25_reactor_wakes_on_events_without_periodic_scanning \
  -- --nocapture --test-threads=1
```

Run the existing reactor and signal compatibility matrix:

```bash
cargo test --test syscalls pending_reactor -- --nocapture --test-threads=1
cargo test --test syscalls stage24_wait_sigmask_reactor \
  -- --nocapture --test-threads=1
cargo test --test syscalls stage12_pending_sleep_reactor \
  -- --nocapture --test-threads=1
```

The Stage 25 fixture intentionally leaves one pipe read idle for 250
milliseconds while an unrelated unread one-shot timerfd expires. Its trace
groups sweeps by readiness generation. The old two-millisecond scanner, or a
buggy repeated zero-duration timer sleep, would produce many sweeps for the
same unchanged generation; the event-driven implementation produces only
finite sweeps tied to registration, the timer deadline, explicit state
transitions, and completion.

## Known Limitations and Divergences

- The readiness generation is sandbox-wide rather than one queue per
  resource, so unrelated mutating syscalls may cause extra finite sweeps.
  This is intentionally simpler than gVisor's `waiter.Queue`.
- Host descriptor registrations are reconstructed after each wake. This is
  appropriate for the small inherited-stdio set but not yet optimized for a
  large host-fd population.
- The netstack still wakes on its own smoltcp protocol schedule for TCP
  timers, but idle protocol ticks do not publish reactor wakes.
- Signals do not interrupt guest code that never enters a syscall; delivery
  still occurs at the Sentry's syscall boundary.

The detailed rationale is in
[`docs/design/stage-25-event-driven-reactor.md`](../design/stage-25-event-driven-reactor.md).
The implementation landed in
[commit `58d62a2`](https://github.com/provon/avisor/commit/58d62a2).
