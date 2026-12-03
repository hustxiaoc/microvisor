# Stage 5 — Consolidation: Most of gVisor's Common Functionality

**Milestone:** a statically linked `busybox sh` runs inside the sandbox and
passes a scripted smoke suite — file ops, pipes, signals, job-control
basics, and a `nc` network client — and the compatibility matrix shows the
common syscalls green.

**History:** built on the
[Stage 4 process/signal baseline](stage-4-processes-signals-compatibility.md).
This stage's commit: [`9e9b085`](https://github.com/provon/avisor/commit/9e9b085).
See the [learning plan](../LEARNING_PLAN.md#stage-5--consolidation-most-of-gvisors-common-functionality),
the [design boundaries](../design/stage-5-boundaries.md), and the
[security boundary analysis](../design/security-boundary.md).

## Concepts learned

**Time is a kernel service, not a hardware read.** Native Linux vends clocks
through the vDSO so reads cost no syscall; a user-space kernel with no vDSO
sees every read as a trapped syscall and must answer it *consistently* —
CLOCK_MONOTONIC must never jump backwards, and it must mean the same thing
to every task in the sandbox. We rebase MONOTONIC/BOOTTIME to sandbox uptime
(the guest cannot observe the host's boot time), pass REALTIME through, and
read CPU clocks from `/proc/<pid>/stat` so they measure the sandboxed task
rather than the Sentry. gVisor does the same warping and additionally
emulates the vDSO; we skip the emulation (correctness over speed).

**Sleeping is signal delivery's hardest customer.** A thread parked in a
CONTINUE'd `nanosleep` has no notification in flight, so a virtual signal
(recorded only in the Sentry's pending set) cannot interrupt it. We
virtualize sleeps instead: a sliced host sleep that polls the pending set
every 2 ms and answers `EINTR` with the unelapsed remainder — at the cost of
one Sentry worker per sleeper. The same reasoning applies to `poll`/`select`
(now signal-interruptible) and explains why `rt_sigsuspend` already occupied
a worker in Stage 4.

**The 4-argument nanosleep.** x86_64's syscall nr 230 (`nanosleep`) *is* the
kernel's `clock_nanosleep` entry (`clockid, flags, rqtp, rmtp`), and glibc
≥ 2.36 issues it with the full four-argument layout — our two-argument
reading returned `EFAULT` for `req=NULL`. Disassembling the static fixture
(`mov $0xe6,%eax` inside `__clock_nanosleep`) settled which nr glibc really
emits. Lesson: the syscall ABI is what the kernel implements, not what the
man page's synopsis says.

**SIGCHLD is the signal you cannot inherit.** Sandbox children are real
kernel children, so the kernel posts real SIGCHLD on their death — but the
parent's disposition lives only in the Sentry's virtual tables, so the real
signal is ignored and a parent parked in the virtual `sigsuspend` (busybox
`wait`) never wakes. The fix polls the kernel's own bookkeeping:
`/proc/<tid>/task/<tid>/children` plus the state field of each child's stat;
a zombie child is precisely the moment Linux delivers SIGCHLD, and it covers
every death cause (exit, kill, fault) with no exit-path bookkeeping. A second
bug hid behind it: `sigsuspend` must restore the old mask only *after* the
waking handler runs, so the restore rides the delivery path
(`SignalState::suspend_restore`).

**`ioctl` is a per-fd-kind function table, not a syscall.** The kernel
dispatches on `f_op->unlocked_ioctl`; we dispatch on `FdEntry`. The vetted
terminal set CONTINUEs to the real fd (a pty is honestly a pty; a pipe
answers `ENOTTY` natively), pipes answer `FIONREAD` with the buffered count,
regular files with `size − position`, TCP sockets from the smoltcp receive
queue, and everything else is `ENOTTY` without touching the kernel.

**The kernel's `O_PATH` rules shape the protocol.** Path-based `chmod`
cannot be `O_PATH` + `fchmod` (EBADF before kernel 6.6), `fchmodat2` does
not exist before 6.6, and `fchownat(fd, "", …, AT_EMPTY_PATH)` works on
`O_PATH` fds — we probed all three on the 5.15 host. So mode changes go
through the confined-parent + `fchmodat` pattern (like Stage 2's `mkdir`),
ownership can use either form, and `Tsetattr` stays fid-based for real fds.

**Small ABI facts that bite.** `getpriority` returns `nice + 20` on the wire
(glibc subtracts 20); `MFD_CLOEXEC` is `0x1` not `0x8`; glibc's
`sched_getaffinity` wrapper returns 0/-1, not the kernel's byte count;
`struct termios` is 60 bytes with `NCCS=32`; `mkdir("/")` must be `EEXIST`
(busybox `mkdir -p` walks from `/`); an empty 9P path means "by fid", so the
root travels as `.`.

## What was built

- **`time.rs`** — virtual clocks, the sliced sleep engine, per-sandbox PRNG.
- **`ioctl.rs`** — per-fd-kind ioctl dispatch + terminal pass-through set;
  the supervisor saves/restores the tty termios around interactive runs.
- **`fsops.rs`** — the mutating file surface (`chmod`/`chown`/`truncate`/
  `rename`/`symlink`/`link`/`fsync`/`statx`) over four new 9P messages
  (`Tsetattr`, `TsetattrPath`, `Trename`, `Tsymlink`, `Tlink`, `Tfsync`) with
  Gofer-side confined execution.
- **`misc.rs`** — `uname`, `sysinfo`, per-process rlimits, `prctl`,
  `sched_*`, capabilities, priority, credentials.
- **fd-family additions** — `memfd_create` (writable MemFile), `/dev/null` +
  `/dev/zero` (`FdEntry::NullDev`), `readv`, `pread64`/`pwrite64`,
  `select`/`pselect6` over a refactored `poll_fds` core, arena `mremap`.
- **busybox smoke suite** — `tests/syscalls.rs` builds a busybox root
  (static binary + relative applet symlinks) and runs a scripted shell
  session plus an `nc` network leg through the veth pair.

## End-to-end: how `busybox sh -c 'cat f | tr a-z A-Z > out' & wait` works

1. The CLI loads the static busybox, forks the sandbox init, hands over the
   notification fd; the init execs busybox in-process (Stage 4 trampoline).
2. `sh` parses the script, forks (real clone + virtual snapshot), the child
   execs `cat`; the pipeline is two pipe fds duplicated onto stdin/stdout.
3. `cat` reads via 9P positioned reads; `tr` writes into the pipe queue; the
   redirect target is opened `O_CREAT|O_TRUNC` through the Gofer.
4. `wait` calls `wait4(-1, WNOHANG)` (0, children alive) then parks in the
   virtual `sigsuspend`. The Sentry's worker polls
   `/proc/<sh>/task/<sh>/children`, sees the consumer turn into a zombie,
   posts a virtual SIGCHLD, and the parked call answers `EINTR`; the
   delivery path restores the pre-suspend mask and runs the shell's real
   SIGCHLD handler through the trampoline. `wait4` then reaps for real.

## Run and verify

```sh
cargo build --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                       # busybox legs skip without the env var

# busybox smoke (static busybox required):
apt-get download busybox-static && dpkg -x busybox-static_*.deb /tmp/bb
AVISOR_BUSYBOX=/tmp/bb/bin/busybox cargo test --test syscalls stage5 -- --nocapture

# manual: a busybox root with applet symlinks
mkdir -p /tmp/bbroot/bin && cp /tmp/bb/bin/busybox /tmp/bbroot/bin/
for a in sh cat echo ls mkdir rm ln mv chmod; do ln -s busybox /tmp/bbroot/bin/$a; done
PATH=/bin ./target/debug/avisor run --root /tmp/bbroot /tmp/bbroot/bin/busybox \
    sh -c 'mkdir -p /t && echo hi > /t/f && cat /t/f'
```

The net leg needs passwordless `sudo` (veth pair); the smoke suite's other
legs run unprivileged. `RUST_LOG=avisor=trace` shows every answered
syscall; compare with `strace -f` on the native binary.

## Known limitations and divergences from gVisor

- The Sentry and Gofer are **not themselves sandboxed** — the security
  boundary document enumerates exactly what an escape buys and how gVisor's
  three layers (filtered Sentry, stripped gofer mount namespace, minimal
  channel) differ.
- rlimits are stored but unenforced; advisory locking is a stub; terminal
  state is host-wide; the PRNG is not a CSPRNG; SIGCHLD wakeup can lag by
  one reactor poll interval (2 ms since Stage 14); `mount`/`unshare` are
  refused rather than
  virtualized (gVisor implements tmpfs and user namespaces).
- The full divergence list lives in
  [`docs/design/stage-5-boundaries.md`](../design/stage-5-boundaries.md) and
  the per-syscall matrix in [`docs/syscalls.md`](../syscalls.md).

## Follow-up: real TTY support

Commit [`57ec03e`](https://github.com/provon/avisor/commit/57ec03e)
closed the gap that made interactive shells print "can't access tty; job
control turned off". Three ideas did the work, each a direct consequence of
the architecture:

- **`/dev/tty` is the supervisor's own host fd.** The sandbox shares the
  CLI's session, so the host `/dev/tty` *is* the sandbox's controlling
  terminal. The virtual fd number differs from the host fd, so the terminal
  ioctl set is performed supervisor-side (`FdEntry::Tty`), and
  `TIOCSPGRP` updates the real backing process group, so Ctrl-C reaches the
  guest's foreground job. Stage 19 later added virtual-ID translation for
  `TIOCGPGRP`, `TIOCSPGRP`, and `TIOCGSID`.
- **The launcher must own the foreground.** The supervisor puts the sandbox
  init's process group in the terminal's foreground at `run()` start
  (restored on exit). Without it, busybox `setjobctl` sees itself in the
  background and stops itself with `SIGTTIN` — and with no outer
  job-control shell to `SIGCONT` it, the session deadlocks. The stdio
  identity rule had to become CONTINUE for the same reason: after the
  handoff the supervisor is a *background* process and its tty reads fail,
  while the guest reads in the foreground with real `SIGTTIN` semantics.
- **The long tail is where the bugs live.** `getpgrp` (nr 111) was
  unhandled — BusyBox compares it against `tcgetpgrp` during job-control
  init, and the default `ENOSYS` arm sent the shell down the self-`SIGTTIN`
  path. Stage 19 kept that invariant by translating the tty ioctl result to
  the same virtual group ID. And the reaper had to learn about children that die by signal and
  are reaped by their *sandbox* parent: those exits produce no notification
  and no `waitpid` of our own, so their task entries leaked until the
  shutdown grace (an 8-second stall on every interactive exit).

The interactive pty test (`stage5_busybox_interactive_job_control`) drives
a real session — controlling terminal via `setsid`+`TIOCSCTTY`, cursor
queries answered like a terminal emulator — through banner, `jobs`,
`kill %1`, Ctrl-C, and `exit`.
