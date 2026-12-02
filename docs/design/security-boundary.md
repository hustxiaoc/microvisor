# The Security Boundary (Stage 5)

Microvisor is a learning project, **not a security boundary** (see the README
and `AGENTS.md`). This document exists because the Stage 5 learning plan asks
the question precisely: *which host capabilities does the Sentry retain, and
what would an attacker gain by escaping into it?* Answering it honestly is
how we learn where gVisor's hardening actually lives — and how far our toy is
from it.

## The three processes and their privileges

```
CLI (microvisor)                Gofer                       Sandbox tree
─────────────────               ─────────────────────       ─────────────────
unfiltered, full user creds     unfiltered, full user creds seccomp-filtered
seccomp notify listener    ←9P→ confined to --root fd        every syscall
process_vm_readv/writev         host file syscalls           trapped
AF_PACKET / TUN fd              (no network, no exec)
```

- **The CLI/Sentry** runs unfiltered with the invoking user's full
  credentials. It must: install the filter, dequeue notifications, read and
  write child memory (`process_vm_readv`/`process_vm_writev`), reap children
  (`waitpid`), deliver signals (`kill`/`tgkill`), and service stdio on the
  inherited fds 0–2. With `--net` it additionally holds an `AF_PACKET`
  socket (needs `CAP_NET_RAW`, typically via sudo) or a TUN fd.
- **The Gofer** also runs unfiltered with the user's credentials. Every file
  operation is confined by `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)`
  against the root fd — but that is a *path* confinement, not a privilege
  reduction: the Gofer can do anything the user can do to any file under the
  root, and nothing stops a compromised Gofer from simply opening files
  elsewhere with plain `open`.
- **The sandbox** is the only filtered component. Its filter is
  trap-everything (`TrapAllExcept(&[])`); the kernel executes only the
  syscalls we CONTINUE, and those are enumerated in the dispatch table.

## Host syscalls the Sentry itself makes

An inventory of the supervisor's own host surface (what a Sentry compromise
inherits):

| Purpose | Host syscalls |
| :--- | :--- |
| Notification channel | `seccomp()`, `ioctl(NOTIF_RECV/SEND/ID_VALID)` |
| Child memory access | `process_vm_readv`, `process_vm_writev` |
| Lifecycle | `clone`/`fork`, `waitpid`, `kill`, `tgkill`, `prctl(PR_SET_CHILD_SUBREAPER)` |
| fd handoff | Unix socket, `SCM_RIGHTS`, `pidfd_getfd` |
| stdio identity rule | `read`/`write`/`poll`/`fstat`/`ioctl` on fds 0–2, `tcgetattr`/`tcsetattr` (termios save/restore) |
| Time & randomness | `clock_gettime`, `clock_nanosleep`, `getrandom` (one seed at spawn), `sync` |
| Introspection | `/proc/<pid>/stat`, `/proc/<pid>/task/<tid>/children`, `/proc/meminfo` reads |
| Network | `AF_PACKET` socket or TUN fd, `poll` |

The Gofer's host surface: `openat2`, `pread`/`pwrite`, `getdents64`,
`readlinkat`, `faccessat2`, `mkdirat`, `unlinkat`, `fchmod`/`fchown`/
`ftruncate`, `fchmodat`/`fchownat`, `renameat2`, `symlinkat`, `linkat`,
`fsync`/`fdatasync`, `fstat`, `close`.

## What an escape buys

An attacker who gains code execution in the Sentry (e.g. via a memory-safety
bug in notification handling — all child-memory parsing is `unsafe`-adjacent
and TOCTOU-exposed by design) gets:

1. **The user's full host credentials.** The Sentry is an ordinary process;
   nothing constrains it. This is the single biggest divergence from gVisor.
2. **The 9P channel to the Gofer**, which performs file I/O on request. The
   channel itself is trusted, but since Stage 10 the Gofer is confined by
   Landlock or a namespace pivot: even a compromised Gofer cannot reach
   files outside the rootfs.
3. **Arbitrary answers to sandbox syscalls** — total control over the
   sandbox's view of the world (which it already has by design).
4. **`CAP_NET_RAW`** when started with sudo for the AF_PACKET backend —
   packet injection on the host network.

gVisor's answer to the same question is layered: the Sentry is itself
seccomp-filtered to a few dozen syscalls with no filesystem access; the gofer
runs with a stripped mount namespace (set up by the privileged `runsc`
starter) so even a compromised gofer cannot reach the host fs; the two
communicate over a minimal 9P channel exactly like ours. Microvisor
implements none of these three layers — reproducing them requires privileges
(namespaces, chroot) that a rootless learning sandbox deliberately avoids.
The architectural separation (Sentry never touches host files, all file I/O
through the Gofer) is preserved, so the *shape* of the boundary is visible
even though it is not enforced.

## Deliberate holes in the sandbox filter

The filter traps everything, but the *handlers* deliberately pass some
syscalls through to the host kernel (`Response::Continue`). Each is a
conscious decision, reviewed per stage:

- **Thread-local state** (`arch_prctl`, `set_tid_address`, `set_robust_list`,
  `rseq`): cannot be performed remotely.
- **Process lifecycle** (`exit`/`exit_group`, `wait4`/`waitid`, `getpgid`/
  `setpgid`/`setsid`/`getsid`, `rt_sigreturn`): the real parent/child
  relationship is the implementation (Stage 4 design).
- **Real ids** (`getpid`/`gettid`/`getppid`, `getuid`/`geteuid`/`getgid`/
  `getegid`, `getgroups`/`setgroups`): the sandbox shares the Sentry's
  credentials; the honest answer is the real one (`setgroups` as non-root
  fails EPERM natively, which is exactly right).
- **Terminal ioctls on stdio** (Stage 5): the vetted set (`TCGETS`, `TCSETS`,
  `TIOCGWINSZ`, `TIOCGPGRP`, ...) continues to the real fd so a pty behaves
  like a pty. Everything outside the set is `ENOTTY` without touching the
  kernel. `/dev/tty` is opened by the supervisor and its ioctls are
  performed supervisor-side on the host fd (the virtual fd number differs,
  so CONTINUE is impossible). Consequences: guest termios changes mutate
  the CLI's terminal (saved/restored around interactive runs), and the
  supervisor puts the sandbox's process group in the terminal's foreground
  for the duration of the run (restored on exit) so job control and Ctrl-C
  reach the guest.
- **fd-based setattr on real fds** (Stage 5): `fchmod`/`fchown`/`ftruncate`/
  `fsync` on stdio or pre-jump fds continue; Gofer-backed fds use 9P.
- **Advisory no-ops**: `flock`, `fadvise64`, `madvise`, `msync`, `sched_`
  setters, `setpriority`, `setsockopt` succeed without effect (documented
  per-syscall in `docs/syscalls.md`).

## Known unhardened areas (carried forward)

- **TOCTOU on child memory**: `process_vm_readv` copies race with a
  multi-threaded child (Stage 1 note; Stage 4 made children real, the race
  is now real too — handlers that validate-then-use a buffer are exposed).
- **The Gofer is not sandboxed** (no chroot/namespaces — unprivileged
  Microvisor cannot); its attack surface is the 9P codec plus every host
  syscall it proxies.
- **x32 ABI leak**: x32 syscalls fall through to USER_NOTIF and are refused
  as unknown numbers — fail closed, but should become an explicit arch check.
- **Arenas never shrink**; **rlimits are a stored fiction**; **terminal state
  is host-wide**, all documented in `docs/syscalls.md`.
