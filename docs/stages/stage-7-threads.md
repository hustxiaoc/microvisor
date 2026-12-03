# Stage 7 — Threads and Futexes

**Milestone:** multithreaded programs run under full syscall supervision —
the pthread fixture (mutex/condvar counter, thread-created pipe and mmap
visible to the main thread) and Python 3.11's `threading` (4 threads, a
`Lock`, `join`) both pass, and dead threads are reaped without shutdown
stalls.

**History:** builds on the
[Stage 4 process model](stage-4-processes-signals-compatibility.md) (real
clone + virtual snapshots) and
[Stage 6 dynamic loading](stage-6-dynamic-loading.md) (which landed the
`futex` CONTINUE). This stage's commit:
[`102039f`](https://github.com/provon/avisor/commit/102039f).
See the [learning plan](../LEARNING_PLAN.md#stage-7--threads-and-futexes).

## Concepts learned

**A thread is a task that shares, not a process that copies.** Linux
`CLONE_THREAD` creates a task in the same thread group (one tgid, one pid
as far as `getpid` is concerned) with shared VM, fd table, and signal
dispositions. Avisor's Task/Process model already had the right shape:
the Stage 4 `snapshot_for_clone` shares everything when `CLONE_VM` is set,
and, at Stage 7, `getpid`/`gettid` continued to real IDs. Stage 19 later
replaced that guest-visible identity with Sentry-owned IDs. What was missing was the
*claiming* of that shared snapshot.

**`/proc` cannot tell you who created a thread.** The fork-snapshot
protocol matched a new task's `/proc/<tid>/stat` ppid against the creator's
tid — exact for fork, but for `CLONE_THREAD` the kernel reports the *group
leader's parent*, never the creating thread. Every thread therefore fell
into the "fallback process" path: a private fd table, a private memory
tracker, a private signal state. The fixture still passed — mutexes and
futexes live in the real shared address space and never touch virtual
state — which is exactly what made the bug dangerous: a thread that opened
a file or mapped memory would have seen a different universe. The fix
matches a pending snapshot by *shared thread group*: a thread child's tgid
equals its creator's tgid, so the claim looks up a queued snapshot whose
creator belongs to the same group. Concurrent creators in one group may
swap snapshots harmlessly — they are `Arc::clone`s of the same `Process`.

**The best futex implementation is no implementation.** A futex word lives
in the shared address space; the sandbox's threads are real kernel threads
in that same space. CONTINUE-ing `futex(2)` preserves the kernel's atomic
wait/wake, timeouts, priority inheritance, and — because
`set_robust_list` also CONTINUEs — robust-mutex death notification, all
without the Sentry touching anything. The one documented gap: a *virtual*
signal (recorded only in the Sentry's pending set) cannot interrupt a
thread parked in a real futex wait, because no notification is in flight —
the same class of limitation as pre-Stage-5 `nanosleep`, and acceptable
because pthread synchronization is not supposed to depend on signal
interruption.

**One staging lock, many threads.** The exec/signal staging region is
global to the sandbox and owned per-tgid; concurrent signal deliveries to
threads of one process serialize on the reserve spin-lock and complete in
order. No new locking was needed — but it had to be verified, not assumed.

## What was built

- `TaskTable::claim_snapshot` matches CLONE_THREAD children by shared tgid
  (exact-ppid match stays for fork).
- `tests/programs/threads.c`: 4 threads × 10000 mutex-protected increments,
  a condvar handshake, a pipe created *by a thread* and read by main (the
  shared-fd-table proof), a thread-made anonymous mmap verified by main,
  and clean thread exit/join.
- `stage7_python_threading`: Python 3.11 `threading` with a `Lock` —
  dynamic loading (Stage 6) + threads (Stage 7) composed.

## Run and verify

```sh
cargo build --workspace
cargo test --workspace
cargo test --test syscalls stage7 -- --nocapture

# manual:
cc -static -O2 -pthread -o /tmp/threads tests/programs/threads.c
./target/debug/avisor run /tmp/threads
python3 -c 'import threading; ...'   # under `avisor run`
```

## Known limitations and divergences

- **Virtual signals do not interrupt futex waits** (see above); real
  signals (SIGUSR2 trampoline delivery, SIGKILL) behave natively.
- **`execve` from a multithreaded process is not de-threaded.** Linux kills
  sibling threads on exec; our in-process trampoline replaces the address
  space while siblings keep running in it. exec from a thread is refused
  territory — use fork+exec (the common case) — and is documented in the
  boundaries note.
- **Process-shared futexes across `fork`** work only on truly shared
  mappings; Stage 6's eager file snapshots are not coherent shared memory
  (a known Stage 6 boundary), so a futex in a file-mapped page shared
  between parent and child is not reliable.
- **Thread ids are real** and can be reused by the kernel for new threads
  of the same group; a stale table entry is harmless because the shared
  `Process` is identical either way.
