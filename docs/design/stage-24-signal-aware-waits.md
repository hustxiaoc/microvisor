# Stage 24 Design: Signal-Aware Wait Syscalls

## Native Linux Model

`ppoll(2)`, `pselect6(2)`, `epoll_pwait(2)`, and `epoll_pwait2(2)` close the
classic race between unblocking a signal and entering a wait: a program that
blocks a signal everywhere *except* while it sleeps would otherwise need two
syscalls (`rt_sigprocmask` + `poll`), and a signal arriving in between is
either lost or delivered before the wait begins. The `p*` variants take an
extra `sigmask` argument and atomically install it as the calling thread's
blocked set for the duration of the wait.

The kernel implementation is `set_user_sigmask()` / `restore_user_sigmask()`
in `fs/select.c` (epoll has an open-coded twin in `fs/eventpoll.c`):

- A NULL mask means "no swap", and `sigsetsize` is then never examined
  (native-verified on 5.15 for all four syscalls: `ppoll(NULL, …, NULL, 8)`
  succeeds). A non-NULL mask with `sigsetsize != sizeof(sigset_t)` (8 on
  x86_64) is `EINVAL`; an unreadable mask pointer is `EFAULT`.
- `sigsetsize` is validated even when the wait would complete immediately.
- SIGKILL and SIGSTOP are stripped from the temporary mask
  (`sigdelsetmask`) — they can never be blocked.
- `pselect6`'s sixth argument is not the mask itself but a pointer to
  `{ sigset_t *ss; size_t ss_len }`, so a bad outer pointer is `EFAULT`
  before the inner pair is even examined, and a NULL inner pointer with a
  nonzero length behaves like any other NULL mask (no swap).
- On every exit path the original mask is restored: readiness, timeout,
  and argument errors restore it in the syscall body.
- On signal interruption the wait returns `-EINTR`, and the restore is
  deferred by exactly one step (`set_restore_sigmask()` /
  `TIF_RESTORE_SIGMASK`): the *delivery decision* runs under the temporary
  mask (that is the whole point — the signal the caller unblocked must wake
  the wait), and the handler **also runs under the temporary mask**. The
  original mask is pre-loaded into the handler frame's `uc_sigmask`
  (`sigmask_to_save()` returns `saved_sigmask` while the flag is set), so
  the restore lands when the handler's `rt_sigreturn` executes — before the
  wait's caller resumes. This was verified empirically for Stage 24: a
  handler woken from `ppoll` observes a signal that is blocked in the
  original mask but unblocked in the temporary one as *unblocked*
  (`usr2_blocked=0` in the fixture).

`epoll_pwait2(2)` (kernel 5.11+) is `epoll_pwait` with a relative
`timespec` timeout pointer instead of a milliseconds `int`; the sigmask
contract is identical.

A signal that is blocked by the *temporary* mask does not interrupt the
wait, even when the original mask would have allowed it; the wait then
completes by readiness or timeout, and the still-pending signal is delivered
when a later `rt_sigprocmask` unblocks it. Conversely, readiness wins over a
simultaneously pending signal: the wait returns the ready fds, the original
mask is restored first, and the signal is delivered only if the original
mask allows it.

## gVisor Model

gVisor keeps a `BlockedMask` per task and its wait paths swap it around the
sleep: `ppoll`/`pselect`/`epoll_pwait` in
[`pkg/sentry/syscalls/linux`](https://github.com/google/gvisor/tree/master/pkg/sentry/syscalls/linux)
call `t.BlockAndSwap(newMask)` before blocking and restore the saved mask on
the way out (Go's `defer` makes "every exit path" structural). Signal
wakeups come from the task's waiter set: a signal that becomes deliverable
under the swapped mask wakes the wait with `EINTR`, and delivery itself is
performed by the task's signal machinery after the mask is restored.

## Avisor Model

Per-thread masks already exist (`SignalState.masks`, keyed by real tid —
Stage 17), and every poll-family reactor continuation already breaks its
wait with `EINTR` when `signal::deliverable_pending(tid)` fires, evaluated
against whatever mask is currently installed. Stage 24 therefore adds
exactly the kernel's swap protocol and nothing else:

- **`signal::parse_wait_sigmask(t, SigmaskArg)`** mirrors
  `set_user_sigmask`'s validation: NULL mask → no swap (the size is never
  examined, native-verified on 5.15); non-NULL mask with size != 8 →
  `EINVAL`; unreadable mask → `EFAULT`; SIGKILL/SIGSTOP stripped.
  `pselect6`'s `{ss, ss_len}` pair is unmarshalled by the select handler and
  fed through the same function.
- **`signal::WaitMaskSwap`** is the guard that owns the temporary mask. It
  is installed at dispatch, before the first readiness snapshot, so argument
  validation and the swap are atomic with respect to the wait exactly as in
  the kernel. It is *not* installed when the sigmask argument is NULL —
  plain `poll`/`select`/`epoll_wait` are untouched.
- **Restore on every exit path**, mirroring `restore_user_sigmask`:
  - *Immediate completion* (ready fds, zero timeout, snapshot error): the
    handler restores the old mask before returning, so the dispatch
    wrapper's `deliver_on_answer` evaluates deliverability under the
    *original* mask — readiness-then-restore-then-deliver, as native.
  - *Parked wait*: the guard moves into `PendingPoll` / `PendingSelect` /
    `PendingEpollWait`. Readiness, timeout, and error arms restore it
    before answering.
  - *Signal interruption*: the EINTR arm defers the restore past the
    delivery, matching the kernel's `TIF_RESTORE_SIGMASK`/`uc_sigmask`
    protocol. The arm records the pre-wait mask in the per-thread
    `suspend_restore` handshake; `deliver_on_answer` moves it onto the
    per-thread `sigreturn_restore` **LIFO stack** when it stages the
    handler. The handler therefore runs under the *temporary* mask
    (native-verified), and the CONTINUE'd `rt_sigreturn` dispatch pops the
    stack — the virtual half of the kernel applying `uc_sigmask` at
    sigreturn. The stack (not a slot) makes nested handlers restore in
    frame order. If a concurrent signalfd read consumes the signal between
    the readiness check and delivery, no handler is staged, the arm
    un-records the handshake, and the wait continues under the temporary
    mask (no spurious EINTR with no staged handler).
  - *Cancellation, task death, reactor shutdown, registration failure*: the
    guard's `Drop` restores the mask. This is the same discipline Stage 14
    established for `rt_sigsuspend`, and `PendingSignalSuspend` is migrated
    onto the shared guard so the two mechanisms cannot drift — which also
    corrects sigsuspend's Stage 14 restore timing (its handler now runs
    under the temporary mask too; the Stage 14 test never observed the
    in-handler mask, so the divergence was invisible until now).
- **Reactor integration is mask-driven.** At Stage 24 the reactor's bounded
  sweep re-evaluated `deliverable_pending` under the currently installed
  temporary mask. Stage 25 preserves that readiness check but now invokes it
  after explicit signal/state publication rather than a fixed-rate scan. A
  signal unblocked only by the temporary mask wakes the parked wait; a signal
  blocked by it does not.

### The deferred-restore state becomes per-thread

Stage 14 stored the deferred restore in a single `Option<(tid, mask)>` slot
per process. That is racy for concurrent masked waits in one process: two
parked threads overwrote each other's slot, and one thread's "was my slot
consumed?" check could observe (and clear) the other's entry, losing a mask
restore. Stage 24 keys both the `suspend_restore` handshake and the
`sigreturn_restore` stack by real tid, which is race-free because a thread
can only be parked in one wait at a time. `rt_sigsuspend` shares the fix.

### `epoll_pwait2`

New syscall number 441 in `avisor-abi`, a dispatch arm, and a thin wrapper
that decodes the relative timespec into the same deadline the
millisecond-based `epoll_pwait` computes; both then share one core with
`epoll_wait` (which passes a NULL mask and is therefore unchanged).

## Divergences and Limits

- The validation *order* for multiple simultaneously-invalid arguments
  (e.g. a bad fd-set pointer AND a bad sigsetsize in one `pselect6` call)
  follows Avisor's existing handler structure (fd sets, then timeout, then
  sigmask) rather than the kernel's exact sequence. Single-error cases —
  the only ones tests can observe deterministically — match.
- Signals still arrive only at syscall boundaries and through reactor wake
  publication; a task spinning in userspace is not interrupted (Stage 4
  divergence, unchanged).
- No `SA_RESTART`: an interrupted wait returns `EINTR` even for handlers
  registered with `SA_RESTART` (Stage 4 divergence, unchanged).
- If a nested signal is delivered while a masked wait's handler runs, the
  deferred restore pops at the *inner* handler's `rt_sigreturn`; the kernel
  would keep the temporary mask until the outer frame. No known workload
  nests a handled signal inside a masked wait's handler.
- `siglongjmp` out of a woken handler skips `rt_sigreturn`, so the deferred
  restore is dropped with the thread's state (native restores from the
  `sigjmp_buf` instead).
- The native-comparison fixture for `epoll_pwait2` requires host kernel
  ≥ 5.11; the development target (5.15) qualifies.

## Verification

- `tests/programs/wait_sigmask.c` — native-compared functional matrix:
  EINTR, timeout, blocked-signal-no-EINTR, readiness-beats-signal,
  in-handler mask observation, old-mask restoration, and `EINVAL`/`EFAULT`
  argument validation for all four syscalls.
- `tests/programs/wait_sigmask_reactor.c` — twelve children (more than the
  eight-worker pool ceiling of the pre-Stage-21 design; still the
  regression bound for reactor-owned waits) park in a mix of all four
  syscalls with swapped masks; an unrelated trapped `clock_gettime` must
  stay fast, and every child must wake with `EINTR`, run its handler, and
  observe its original mask restored.
