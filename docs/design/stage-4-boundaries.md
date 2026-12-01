# Stage 4 Design Boundaries

- Linux supplies real PIDs, waits, and the seccomp listener inherited across
  fork. The Sentry associates a child with the parent's queued snapshot at its
  first notification. This FIFO assumes first-notification order matches clone
  order when a parent creates children with differing state. Failed clones and
  partial `CLONE_THREAD` support are not a full Linux thread model.
- An in-process exec cannot wake a `vfork` parent as a native `execve` would.
  `minish` uses fork for pipelines. Exec supports static ELF images, can leave
  old mappings (including the stack), and does not remove sibling threads.
- `SIGUSR2` is reserved at the native layer. Virtual dispositions apply to
  sandbox-originated signals, and only at notification boundaries. Signal masks
  are per process, real-time signals coalesce, `SA_ONSTACK` and `SA_RESTART`
  are not implemented, and `sigsuspend` occupies a worker. A virtual default
  `SIGUSR2` uses native `SIGKILL`; `SIGSTOP` is not implemented.
- Gofer-backed files and pipes share open-description lifetimes across clone
  snapshots and dup. Some fd status flags remain per-slot, socket lifetimes
  do not yet have equivalent reference counting, and advisory locking is stubbed.
  Epoll uses sampled readiness rather than Linux waitqueues; socket backlog and
  epoll use cases outside the smoke test are not promised.
- `/proc` files are open-time snapshots. `cpuinfo` identifies one toy CPU,
  `meminfo` reports the configured brk arena, and `mounts` lists the logical
  root/proc/sys layout. They do not expose host configuration or arbitrary PIDs;
  directory enumeration is not implemented for these trees.
- The CLI catches `SIGTERM`, `SIGINT`, and `SIGHUP` and reaps its private sandbox
  process group and tracked tasks. The initial child also requests
  `PR_SET_PDEATHSIG`, but Linux clears that setting across fork, so a forcibly
  killed supervisor can still leave grandchildren. Fixed virtual addresses are
  per address space: an orphan does not reserve the staging address in a new CLI.
