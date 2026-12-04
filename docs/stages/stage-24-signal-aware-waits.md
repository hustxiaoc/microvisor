# Stage 24 — Signal-Aware Wait Syscalls

## Concepts Learned

`ppoll(2)`, `pselect6(2)`, `epoll_pwait(2)`, and `epoll_pwait2(2)` exist to
close a race that cannot be closed with two syscalls. A program that wants to
block a signal everywhere *except* while it sleeps would otherwise run
`rt_sigprocmask` and then `poll`, and a signal arriving in between is either
lost or delivered before the wait begins. The `p*` variants take a `sigmask`
argument and install it **atomically** with the wait.

The kernel side is `set_user_sigmask()` / `restore_user_sigmask()` in
`fs/select.c`, and two of its details were verified empirically for this
stage because the man pages do not pin them down:

- **A NULL mask means the size is never examined.** `ppoll(NULL, …, NULL, 8)`
  succeeds on kernel 5.15; only a non-NULL mask with `sigsetsize != 8` is
  `EINVAL`. (glibc's own wrappers always pass 8 or 0, so this only matters
  for raw `syscall(2)` callers.)
- **The woken handler runs under the *temporary* mask.** On signal
  interruption the wait returns `-EINTR`, but the restore is deferred
  (`set_restore_sigmask` / `TIF_RESTORE_SIGMASK`): the delivery *decision*
  runs under the temporary mask — that is the point of the syscall — and the
  handler does too. The original mask is pre-loaded into the handler frame's
  `uc_sigmask` (`sigmask_to_save()` returns `saved_sigmask` while the flag is
  set), so the restore lands when the handler's `rt_sigreturn` executes,
  before the wait's caller resumes. The stage fixture proves it: a handler
  woken from `ppoll` observes a signal that is blocked in the original mask
  but unblocked in the temporary one as *unblocked* (`usr2_blocked=0`).

Two more rules complete the model: readiness beats a simultaneously pending
signal (the wait returns the ready fds, the mask is restored, and the signal
is delivered only if the *original* mask allows it), and a signal blocked by
the *temporary* mask must not interrupt the wait at all — it stays pending
for a later `rt_sigprocmask` to release.

gVisor implements the same contract with `t.BlockAndSwap(mask)` around the
sleep and Go `defer` for the restore; the swap lives in the Sentry's per-task
signal state, exactly where Avisor keeps its per-thread masks.

## What Was Built

- `signal::parse_wait_sigmask` + `SigmaskArg` — the shared
  `set_user_sigmask` validation for all four syscalls: NULL mask → no swap
  (size unexamined), wrong size → `EINVAL`, unreadable mask → `EFAULT`,
  SIGKILL/SIGSTOP stripped. `pselect6`'s `{ss, ss_len}` pair is unmarshalled
  by the select handler and fed through the same function.
- `signal::WaitMaskSwap` — the guard that owns the temporary mask, with the
  kernel's three restore paths:
  - *immediate*: readiness, timeout, and error completions restore before
    the answer is built, so the dispatch wrapper's `deliver_on_answer`
    evaluates deliverability under the original mask;
  - *deferred*: a signal interruption records the pre-wait mask in the
    per-thread `suspend_restore` handshake; `deliver_on_answer` moves it to
    the per-thread `sigreturn_restore` **LIFO stack** when it stages the
    handler (so nested handlers restore in frame order), and the CONTINUE'd
    `rt_sigreturn` dispatch pops it — the virtual half of the kernel's
    `uc_sigmask` protocol;
  - *`Drop`*: reactor cancellation, task death, shutdown, and registration
    failure restore through the guard's destructor.
- The three poll-family reactor continuations (`PendingPoll`,
  `PendingSelect`, `PendingEpollWait`) carry the guard and call it from
  their existing arms; the reactor's `deliverable_pending` checks evaluate
  against the swapped mask with **no reactor changes** — installing the swap
  at dispatch *is* the signal-wakeup integration.
- `rt_sigsuspend` migrated onto the same guard, which also corrects its
  Stage 14 restore timing to the `TIF_RESTORE_SIGMASK` protocol (the Stage 14
  test never observed the in-handler mask, so the divergence was invisible
  until this stage's fixture).
- The deferred-restore state is keyed per thread; the Stage 14 single
  process-wide slot let two concurrently parked threads overwrite each
  other's restore.
- `epoll_pwait2` (syscall 441, kernel 5.11+): the timespec-timeout variant,
  sharing one epoll wait core with `epoll_wait`/`epoll_pwait`.

## End-to-End Walkthrough

A guest thread calls `ppoll(fds, nfds, &ts, &mask)` with SIGUSR1 blocked in
its original mask and unblocked in `mask`:

1. **Dispatch.** The Sentry validates the timespec and the sigmask pair
   (`sigsetsize == 8`, readable pointer), sanitizes SIGKILL/SIGSTOP, and
   installs the temporary mask via `WaitMaskSwap::install` — before the
   first readiness snapshot, so the swap is atomic with the wait.
2. **Park.** Nothing is ready, so the notification moves to the
   pending-syscall reactor with the guard inside `PendingPoll`. The guest
   thread stays blocked on its seccomp notification; no worker waits.
3. **Signal.** Another process calls `kill(pid, SIGUSR1)`. The target's
   *current* mask is the temporary one, so the signal is not blocked: it
   becomes pending. Stage 25's readiness publication wakes the reactor,
   which re-evaluates `deliverable_pending(tid)` under the temporary mask
   and sees it. (Stage 24 originally used the reactor's bounded sweep.)
4. **Deferred restore.** The poll arm calls `WaitMaskSwap::interrupt`: the
   pre-wait mask goes into `suspend_restore[tid]`, and `deliver_on_answer`
   stages the handler, moving the entry onto `sigreturn_restore[tid]`. If a
   signalfd read consumed the signal first, the arm un-records the slot and
   keeps waiting instead of returning a bare `EINTR`.
5. **Handler under the temporary mask.** The staged trampoline runs the
   guest handler; a `sigprocmask` query inside it reports the temporary
   mask (native-verified).
6. **Restore at `rt_sigreturn`.** The handler returns through the kernel
   restorer frame; the CONTINUE'd `rt_sigreturn` pops
   `sigreturn_restore[tid]` and reinstalls the original mask. The guest
   resumes at the `ppoll` call site with `-EINTR`, the original mask in
   effect, exactly as native.

Had the fds been ready instead, step 2 would have restored the mask
immediately and returned the count; a pending signal blocked by the
*original* mask would then stay pending — readiness first, restore, then
deliverability under the original mask, as native.

## Run and Verify

Build and lint:

```bash
cargo build
cargo clippy
```

Run the Stage 24 tests:

```bash
cargo test --test syscalls stage24 -- --nocapture
```

`tests/programs/wait_sigmask.c` runs nine deterministic sub-tests and is
compared against native execution byte for byte: EINTR for all four
syscalls, timeout expiry, a temporary-mask-blocked signal *not*
interrupting, readiness beating a pending signal, the in-handler mask
observation, and the `EINVAL`/`EFAULT` validation matrix (via raw syscalls,
since glibc never passes a bad size). `tests/programs/wait_sigmask_reactor.c`
parks twelve masked waits — three per syscall — beyond the eight-worker
ceiling, proves an unrelated trapped `clock_gettime` stays fast, then wakes
every waiter with SIGUSR1 and checks `EINTR` + handler + restored mask
through exit statuses.

Manual comparison:

```bash
cc -static -O2 -o /tmp/wait_sigmask tests/programs/wait_sigmask.c
/tmp/wait_sigmask                       # native ground truth
./target/debug/avisor run /tmp/wait_sigmask   # must match byte for byte
```

## Known Limitations and Divergences

- Validation *order* for multiple simultaneously-invalid arguments follows
  Avisor's handler structure (fd sets, then timeout, then sigmask), not the
  kernel's exact sequence; single-error cases match.
- If a nested signal is delivered while a masked wait's handler runs, the
  deferred restore pops at the *inner* handler's `rt_sigreturn`; the kernel
  would keep the temporary mask until the outer frame. No known workload
  nests a handled signal inside a masked wait's handler.
- `siglongjmp` out of a woken handler skips `rt_sigreturn`, so the deferred
  restore is dropped with the thread's state (native restores from the
  `sigjmp_buf` instead).
- The pre-existing delivery races documented in `kernel/signal.rs` (a real
  delivery signal can outrun a syscall answer under load, yielding a
  spurious `EINTR`) are unchanged by this stage; the fixtures retry the one
  affected call (`sigprocmask` unblock), matching native semantics.
- The native-comparison fixture requires host kernel ≥ 5.11 for
  `epoll_pwait2`; the development host runs 5.15.

The detailed rationale is in
[`docs/design/stage-24-signal-aware-waits.md`](../design/stage-24-signal-aware-waits.md).
The implementation landed in
[commit `4ce2a15`](https://github.com/provon/avisor/commit/4ce2a15).
