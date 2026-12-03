# Stage 19 Virtual PID Namespace Design

## The Native Mechanism

Linux stores process IDs in nested PID namespaces. A task has one ID in each
ancestor namespace, PID 1 is the namespace's init process, and kernel
subsystems translate IDs at every boundary: clone results, waits, signals,
process groups, procfs, and credentials. See `man 7 pid_namespaces`,
`man 2 clone`, and `man 2 wait4`.

## The gVisor Mechanism

gVisor owns task creation, scheduling, and PID allocation inside the Sentry.
Its `PIDNamespace` maps kernel tasks to namespace-local thread IDs and
thread-group IDs, so syscall implementations never need to expose host task
IDs. The relevant model is
[`pkg/sentry/kernel/pid_namespace.go`](https://github.com/google/gvisor/blob/master/pkg/sentry/kernel/pid_namespace.go).

## The Avisor Mechanism

Avisor deliberately keeps Linux host tasks as its execution platform. The
Sentry allocates monotonic virtual IDs starting at 1 and stores both the host
and guest identities on each `Task`. Process leaders use the same virtual TID
and TGID; `CLONE_THREAD` children receive a distinct TID and retain their
leader's TGID. The initial task is PID/TID 1 with PPID 0.

Most PID-bearing syscalls remain ordinary seccomp user notifications:
`getpid`, `getppid`, `gettid`, signals, `prlimit64`, procfs generation, and
Unix credentials are answered directly from the task table.

Terminal job-control ioctls form another PID boundary. The host tty stores
real foreground process-group and session IDs, while `getpgrp()` and
`getsid()` expose virtual IDs. `TIOCGPGRP`, `TIOCSPGRP`, and `TIOCGSID`
therefore run supervisor-side and translate their payloads. Without this,
BusyBox `ash` sees `getpgrp() != tcgetpgrp()`, concludes it is a background
shell, and loops sending `SIGTTIN` to `kill(0, ...)`.

Three syscall families cannot use `SECCOMP_USER_NOTIF_FLAG_CONTINUE` alone:

1. `clone`, `fork`, and `vfork` must execute in the calling host task, but the
   parent must receive the virtual child ID.
2. `wait4` and `waitid` must preserve the real parent/child relationship, but
   accept and return virtual IDs.
3. Process-group and session calls must update host job-control state while
   translating PID arguments and positive results.

Linux ignores an injected notification result when `CONTINUE` is set.
Therefore the seccomp filter returns `SECCOMP_RET_TRACE` only for those
lifecycle calls. A dedicated ptrace state machine translates registers at the
seccomp event stop, resumes to the syscall-exit stop, and then rewrites the
result. `PTRACE_O_TRACECLONE`, `PTRACE_O_TRACEFORK`, and
`PTRACE_O_TRACEVFORK` keep descendants attached. All file, network, memory,
time, credential, and ordinary signal interception still uses user
notification.

## Mapping Lifetime

Clone entry reserves the virtual ID and a process-state snapshot. Successful
clone exit binds the real child to that reservation before either side resumes.
The live task appears when its first trapped syscall claims the snapshot.
Historical process mappings survive live-task removal until sandbox shutdown:
a parent can select and reap an already-exited zombie, and the wait result can
still be translated after the supervisor observed the child's exit.

ptrace temporarily owns a traced descendant's exit status. A blocking guest
wait cannot enter the host kernel while its selected child is still
ptrace-owned, or Linux may return `ECHILD` to the real parent. The lifecycle
tracer therefore leaves that parent stopped at the seccomp event, consumes the
matching child's final ptrace exit status, and only then resumes the original
wait syscall. Deferred waits are keyed by translated real child ID; an
unrelated child's exit must not wake a positive-PID wait. `WNOHANG` calls are
never deferred.

IDs are not reused. Linux eventually wraps and reuses PIDs, but monotonic
allocation is simpler to inspect and the learning sandbox cannot realistically
exhaust the signed 32-bit space during one run.

## Known Limitations

- This is not a host PID namespace and does not hide sandbox tasks from host
  tools. It only prevents host IDs from appearing in supported guest ABI
  surfaces.
- `clone3` remains unsupported.
- Nested PID namespaces and PID-namespace creation flags remain unsupported.
- Snapshot claiming still occurs on the child's first trapped syscall.
  Concurrent children with different non-thread sharing configurations can
  observe the Stage 4 FIFO limitation.
- Procfs implements process leaders and a focused set of files, not
  `/proc/<pid>/task/<tid>` or the complete Linux procfs ABI.
- Process-group translation maps groups whose leaders are tracked processes.
  Complete orphaned-group and cross-session semantics are future work.
- ptrace is an explicit edge-case platform hook, not the general syscall
  interception mechanism.
