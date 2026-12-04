# Stage 19 — Virtual PID Namespace

**Milestone:** Every supported guest PID surface uses namespace-local IDs:
the initial process is PID/TID 1 with PPID 0, fork returns PID 2, wait returns
the same PID, a later thread receives TID 3 while `getpid()` remains 1, and
`/proc`, signals, process groups, limits, and Unix credentials agree.

## Concepts Learned

Linux PID isolation is more than changing `getpid()`. IDs cross task creation,
wait selection and results, signal routing, process groups, procfs, and
credential ancillary data. A consistent namespace therefore needs one
Sentry-owned identity table and explicit translation at every boundary.

gVisor can implement that directly because its Sentry owns task creation.
Avisor still asks Linux to execute clone and wait operations. Seccomp user
notification can either inject a value or continue the host syscall, but
cannot do both. That limitation is why this stage introduces a narrowly
scoped ptrace lifecycle hook while preserving seccomp user notification for
ordinary syscalls.

## What Was Built

- `Task` now carries real TID/TGID platform identities and virtual
  TID/TGID/PPID guest identities.
- `TaskTable` allocates monotonic IDs, reserves clone snapshots, resolves
  virtual signal targets, and retains historical process mappings for waits.
- `getpid`, `getppid`, `gettid`, positive signal targets, `prlimit64`,
  Unix credentials, and procfs use virtual IDs.
- `/proc` enumerates tracked virtual process leaders and synthesizes virtual
  status/stat/exe/cmdline views.
- The seccomp policy routes only clone, wait, process-group, and session calls
  to `SECCOMP_RET_TRACE`.
- `LifecycleTracer` translates lifecycle arguments and results while the main
  supervisor reaper consumes ptrace stops with `waitpid(__WALL | WNOHANG)`.

## End-to-End Flow

1. The initial task is registered as virtual PID/TID 1.
2. A clone seccomp event reserves the next ID and snapshots Sentry state.
3. Linux creates the real child.
4. At clone exit, the tracer binds the host child to the reservation and
   replaces the parent's return value with the virtual ID.
5. The child's first ordinary trapped syscall instantiates its `Task`.
6. A wait selector is translated to the retained host child ID.
7. A blocking exact-child wait for a ptrace-owned child remains stopped until
   that specific child's final trace exit transfers wait visibility back to
   its real parent. Broad and process-group waits enter Linux immediately so
   another eligible child cannot be hidden behind an unrelated tracee.
8. At wait exit, the returned host ID and `waitid` siginfo are translated back.
9. Procfs and every direct Sentry handler read only the virtual identity.

## Run and Verify

```sh
cargo test --test syscalls stage19_virtual_pid_namespace_is_consistent -- --nocapture
cargo test --test syscalls stage4_fork_and_wait_match_linux -- --nocapture
cargo test --test syscalls stage7_threads_share_virtual_state -- --nocapture
cargo build --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

For the native comparison, compile `tests/programs/pid_namespace.c` and run it
under `strace -f -e trace=clone,fork,vfork,wait4,getpid,getppid,gettid,kill`.
Native Linux returns host-selected IDs; under Avisor the operation sequence and
exit statuses remain the same while IDs are the deterministic `1, 2, 3`
namespace sequence.

## Limitations and Divergences

- Host tools still see the underlying processes because Avisor does not create
  a real Linux PID namespace.
- Nested namespaces, PID reuse, advanced `clone3` extensions, and complete
  procfs thread trees are not implemented. Basic `clone3` v0 process/thread
  creation is translated through the same lifecycle path as legacy `clone`.
- Guest vfork uses host fork semantics because the in-process exec trampoline
  cannot trigger the host kernel's vfork completion event. PID and wait
  results remain compatible, but temporary VM sharing is intentionally absent.
- Job control remains host-backed beneath translated process-group IDs.
- The first-syscall snapshot claim retains the Stage 4 concurrent-clone
  ordering limitation.

The detailed rationale and ptrace boundary are recorded in
[`docs/design/stage-19-virtual-pid-namespace.md`](../design/stage-19-virtual-pid-namespace.md).
The implementation landed in
[commit `67c9000`](https://github.com/provon/avisor/commit/67c9000).
