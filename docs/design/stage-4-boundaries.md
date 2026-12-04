# Stage 4 Design Boundaries

- Linux supplies the real tasks, parent/child relationship, waits, and the
  seccomp listener inherited across fork. Stage 19 overlays a Sentry-owned
  virtual PID namespace: clone and wait arguments/results pass through a
  narrow ptrace lifecycle translator while ordinary syscalls remain seccomp
  user notifications. The Sentry associates a child with the parent's queued
  snapshot at its first notification. This FIFO assumes first-notification
  order matches clone order when a parent creates children with differing
  state. Partial `CLONE_THREAD` support is not a full Linux thread model.
- An in-process exec cannot wake a host `vfork` parent as native `execve`
  would. The lifecycle tracer therefore removes `CLONE_VFORK | CLONE_VM` (or
  changes raw `vfork` to `fork`) before host execution. This preserves child
  and wait behavior but does not expose vfork's temporary shared address
  space. Exec supports static ELF images, can leave old mappings (including
  the stack), and does not remove sibling threads.
- `SIGUSR2` is reserved at the native layer. Virtual dispositions apply to
  sandbox-originated signals, and only at notification boundaries. Signal masks
  are per process, real-time signals coalesce, `SA_ONSTACK` and `SA_RESTART`
  are not implemented. Stage 14 moved `sigsuspend` to the pending-syscall
  reactor. A virtual default
  `SIGUSR2` uses native `SIGKILL`; `SIGSTOP` is not implemented.
- Gofer-backed files and pipes share open-description lifetimes across clone
  snapshots and dup. Some fd status flags remain per-slot, socket lifetimes
  do not yet have equivalent reference counting, and advisory locking is stubbed.
  Epoll uses sampled readiness rather than Linux waitqueues; closing a fd
  deregisters it from every epoll set (Linux semantics), and socket backlog
  and epoll use cases outside the smoke test are not promised.
- `/proc` files are open-time snapshots. `cpuinfo` identifies one toy CPU,
  `meminfo` reports the configured brk arena, and `mounts` lists the logical
  root/proc/sys layout. Stage 19 enumerates tracked virtual process leaders,
  but does not implement every Linux procfs process or thread entry.
- The CLI catches `SIGTERM` and `SIGINT` with a fatal handler that kills the
  sandbox init's private process group (`kill(-init_pid)`: the init called
  `setpgid(0, 0)` at spawn, so fork grandchildren share its group) and the
  Gofer directly, then exits `128+sig`. A lone grandchild would otherwise
  outlive the notification listener and spin on instant `ENOSYS` syscall
  failures. `SIGHUP` still raises the cooperative shutdown flag, and the
  initial child requests `PR_SET_PDEATHSIG`; Linux clears that setting across
  fork, so a forcibly SIGKILLed supervisor can still leave grandchildren.
  Fixed virtual addresses are per address space: an orphan does not reserve
  the staging address in a new CLI.
