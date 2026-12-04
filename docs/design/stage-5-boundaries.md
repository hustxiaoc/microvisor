# Stage 5 Design Boundaries

Deliberate divergences from native Linux and from gVisor introduced by the
Stage 5 consolidation work. Each entry names the mechanism, the divergence,
and the reason. See `security-boundary.md` for the privilege analysis and
`docs/syscalls.md` for the per-syscall matrix.

## Time and randomness

- **CLOCK_MONOTONIC/MONOTONIC_RAW/BOOTTIME are rebased to sandbox uptime.**
  Each clock uses its own host epoch, so RAW remains unaffected by the NTP
  frequency adjustments applied to MONOTONIC. The guest sees its own uptime,
  not the host's; this is the one clock behavior gVisor also virtualizes.
  CLOCK_REALTIME passes the wall clock through (gVisor can warp it; we do
  not). CPU clocks are read from `/proc/<pid>/stat` so they measure the
  sandboxed task, not the Sentry.
- **No vDSO.** Every clock read is a trapped syscall. gVisor emulates the
  vDSO for speed; correctness is identical, performance is not the goal.
- **Stage 12 supersedes the worker-per-sleep implementation.**
  `nanosleep`/`clock_nanosleep` originally used sliced host sleeps and
  occupied one worker per sleeper. They now retain their seccomp
  notifications in the pending-syscall reactor, preserving the same 2 ms
  virtual-signal polling bound and `EINTR` + `rem` behavior without worker
  starvation. `rt_sigsuspend` still uses the older blocking path.
- **getrandom is a per-sandbox xoshiro256\*\*.** Seeded once from the host at
  spawn; `GRND_RANDOM` draws from the same pool (Linux keeps a separate one),
  `GRND_NONBLOCK` is a no-op (the generator is always seeded), and the PRNG
  is not a CSPRNG — acceptable only because this is not a security boundary.

## ioctls and the terminal

- **No devpts.** gVisor implements terminals in the Sentry; we CONTINUE a
  vetted terminal ioctl set (`TCGETS`, `TCSETS[W/F]`, `TIOCGWINSZ`,
  `TIOCSWINSZ`, `TIOCEXCL`, `TIOCNXCL`, `FIONREAD`) on stdio/pre-jump fds
  to the real kernel. Stage 19 handles `TIOCGPGRP`, `TIOCSPGRP`, and
  `TIOCGSID` supervisor-side because their payloads require virtual PID
  translation. A pty is honestly a
  pty (isatty, window size, raw mode all work); a pipe answers `ENOTTY`
  natively. Divergences: guest termios mutations are host-visible (the
  supervisor saves/restores the tty around interactive runs; a SIGKILLed
  supervisor cannot restore), terminal state is host-wide rather than
  per-session, and `SIGWINCH` is not synthesized on `TIOCSWINSZ`.
- **`/dev/tty` is a supervisor-owned host fd** (`FdEntry::Tty`). The sandbox
  shares the CLI's session, so the host `/dev/tty` is the same terminal; the
  virtual fd number differs from the host fd, so CONTINUE is impossible and
  the supervisor performs the terminal ioctl set on the host fd, copying
  termios/winsize across. PID-bearing job-control ioctls translate between
  virtual guest IDs and the real process groups stored by the host terminal,
  so keyboard signals still reach the guest's foreground job. When the CLI
  has no controlling
  terminal the open fails `ENXIO`, exactly like a terminal-less native
  session. This is the terminal half of the stdio identity exception to the
  Sentry/Gofer separation (AGENTS.md): terminals are serviced by the Sentry,
  files by the Gofer.
- **The foreground handoff.** At `run()` start the supervisor puts the
  sandbox init's process group in the terminal's foreground (restored on
  exit, with `SIGTTOU` ignored for the restore). Without it an interactive
  shell sees itself in the background and stops itself with `SIGTTIN`
  (busybox `setjobctl`), and no outer job-control shell exists to `SIGCONT`
  it — a deadlock. With it, Ctrl-C reaches the sandbox's foreground job
  directly instead of the CLI's die handler.
- **Identity stdio reads/writes are CONTINUE'd.** After the handoff the
  supervisor is a background process and its tty reads would fail
  (`SIGTTIN`/`EIO`); the guest is in the foreground and reads fine — and a
  backgrounded guest job that reads the tty gets a real `SIGTTIN`, matching
  POSIX. Dup'd stdio fds (virtual number ≠ host number) cannot CONTINUE;
  the supervisor services those (terminal ioctls included), which is also
  how a dup'd tty fd answers `TIOCGPGRP` correctly.
- **Terminal structures use the kernel wire ABI.** On x86-64, `TCGETS` and
  `TCSETS*` exchange a 36-byte structure with 19 control characters. Glibc's
  public `struct termios` is 60 bytes with 32 control characters and explicit
  speed fields. Supervisor-side terminal handling translates between these
  layouts; copying the libc structure directly would overwrite a guest's
  kernel-sized buffer. `TCSETS*` starts from the current host termios so
  host-only control-character slots and speed fields remain unchanged.
- **`getpgrp` (nr 111) must agree with `TIOCGPGRP`.** Stage 5 initially
  continued both to the host; Stage 19 translates both into the virtual PID
  namespace. Returning IDs from different domains sends BusyBox down the
  self-`SIGTTIN` path.
- **Unknown ioctls are `ENOTTY` everywhere**, never forwarded. Per-kind
  support: pipes answer `FIONREAD` with the buffered count; regular files
  answer `size − position`; TCP sockets answer `FIONREAD` from the smoltcp
  receive queue; `FIONBIO` mutates the slot's nonblocking flag;
  `FIOASYNC` is a no-op.

## File surface

- **Mutations go through 9P extensions**, not a VFS: `Tsetattr` (fid-based
  mode/uid/gid/size), `TsetattrPath` (parent-confined `fchmodat`/`fchownat`/
  `truncate`), `Trename` (`renameat2` flags pass through), `Tsymlink`,
  `Tlink`, `Tfsync`. Path-based mode changes cannot use `O_PATH` + `fchmod`
  (EBADF before kernel 6.6) and `fchmodat2` does not exist before 6.6, so
  the Gofer opens the parent confined and applies by name — the same
  confinement pattern as Stage 2's `mkdir`/`unlink`.
- **`statx` reports `STATX_BASIC_STATS` only** — no birth time, no
  attributes (several real filesystems do the same).
- **`statfs` and `fstatfs` preserve the Sentry/Gofer boundary.** The Gofer
  resolves pathname requests with a confined `O_PATH` handle and calls
  `fstatfs(2)`; fid requests operate on the Gofer's existing open file.
  Synthetic mounts and in-Sentry files currently report the container root
  filesystem because those teaching implementations enforce no independent
  block quota. This intentionally differs from Linux tmpfs, which reports
  mount-specific capacity and a tmpfs magic value.
- **Advisory locking is a stub.** `flock` and the `fcntl` lock commands
  succeed without locking (carried over from Stage 4, now explicit).
- **`chmod` never applies the umask** (matching Linux); `mkdir`/`open` with
  `O_CREAT` do.
- **Hard links and renames stay inside the root** (both parents confined);
  `linkat`'s `AT_SYMLINK_FOLLOW` is not honored.
- **Root-path edge cases**: `mkdir("/")` is `EEXIST` (busybox `mkdir -p`
  walks from `/`); path-based `stat` of `/` travels as `.` on the wire
  because empty-path-means-by-fid in our 9P dialect.

## Process introspection and policy

- **rlimits are a stored fiction**: get/set round-trip per process, defaults
  match common shell values (NOFILE 1024, STACK 8 MiB), nothing is enforced
  (gVisor enforces NOFILE; policing every fd install is future work).
- **Credential syscalls accept only the real ids.** The sandbox shares the
  Sentry's uid/gid; `set*id` to anything else is `EPERM` — the same answer
  an unprivileged native process gets. `getgroups`/`setgroups` CONTINUE (the
  real kernel's answer is the honest one).
- **Scheduling is cosmetic**: `sched_getaffinity` reports all online CPUs,
  setters are validated no-ops, policy is always `SCHED_OTHER`,
  `getpriority` returns 0 (encoded as 20 on the wire, per the syscall ABI),
  `getcpu` is always CPU 0.
- **Capabilities are all zero**; `capset` of anything nonzero is `EPERM`,
  `PR_CAPBSET_DROP` is `EPERM` (no CAP_SETPCAP), `PR_CAPBSET_READ` is 1.
- **`uname` is virtual** (`avisor`/`sandbox`/`5.15.avisor`);
  `sysinfo` reports sandbox uptime with host-derived memory totals.
- **mount/umount2 → EPERM** (the native unprivileged answer; gVisor
  virtualizes tmpfs, we deliberately do not). **unshare/setns → ENOSYS**
  (namespaces cannot be faked cheaply).

## Signals and waiting

- **SIGCHLD is synthesized from `/proc` zombie polling.** Children are real
  kernel children, so the kernel posts real SIGCHLD — but the parent's
  disposition is virtual, so the real signal is ignored. The virtual
  `rt_sigsuspend` loop polls `/proc/<tid>/task/<tid>/children` for a zombie
  and posts a virtual SIGCHLD, which is exactly the moment Linux delivers
  it (exit status ready). Covers every death cause without exit-path
  bookkeeping; Stage 14's reactor poll interval (2 ms) bounds the wakeup
  latency.
- **`sigsuspend` restores the old mask at delivery time**, not at wake time
  (POSIX: the handler runs with the temporary mask). The restore rides the
  delivery path (`SignalState::suspend_restore`); a sigsuspend whose waker
  is a default-action signal applies the same rule.
- **Blocking `poll`/`select` are signal-interruptible** (`EINTR`), matching
  Linux; previously they slept through virtual signals.

## Misc

- **`/dev/null` and `/dev/zero` are virtual device nodes** in the Sentry
  (reads EOF/zeros, writes vanish); no host device is touched. Other `/dev`
  paths resolve through the Gofer like any file.
- **`memfd_create` is an anonymous in-Sentry file** (a writable MemFile):
  read/write/`ftruncate` work, dup/fork share content; `MFD_HUGETLB` and
  seals are refused (`F_ADD_SEALS` → `EINVAL`), matching a memfd without
  `MFD_ALLOW_SEALING` closely enough for glibc's probes.
- **`mremap` is private-arena-only**: shrink frees the tail. Growth first
  reserves adjacent virtual space, removes the loader's host-side arena
  reservation for that tail, and executes a real in-place host `mremap`.
  `MREMAP_MAYMOVE` uses a trusted child-side fixed relocation only when the
  adjacent virtual range is occupied. Both paths preserve VMA contents and
  protections and create a zero-filled extension. Guest-requested
  `MREMAP_FIXED` is refused.
- **`select`/`pselect6` share the pollfd readiness core**; the except set is
  never reported (no OOB data exists), and `pselect6`'s sigmask is swapped
  and restored per the Stage 24 protocol.
- **`syncfs` is a global `sync(2)`** — honest enough for a single-root
  sandbox.
