# Syscall Compatibility Matrix

Per-syscall coverage of Microvisor's virtualization, updated as stages land
(see [`LEARNING_PLAN.md`](LEARNING_PLAN.md)). Each syscall handler lands
together with an integration test and an entry in this table.

Legend:

- ✅ **virtualized** — reimplemented by the Sentry; the host kernel never sees the call
- 🔁 **continued** — trapped, then `SECCOMP_USER_NOTIF_FLAG_CONTINUE` executes it
  for real in the sandboxed thread (used where the effect is inherently
  thread-local; each entry names the stage that will virtualize it)
- 🟡 **partial** — implemented for a subset of cases; the rest is refused
- ⬜ **planned** — not trapped yet or refused with `ENOSYS`

## Stage 4 coverage (additions)

| Syscall | x86_64 nr | Status | Notes |
|---|---|---|---|
| `clone`, `fork`, `vfork`, `clone3` | 56–58, 435 | 🟡 | Real clone plus virtual fd/state snapshot; namespace flags refused; `clone3` returns `ENOSYS`. vfork waits until exit. |
| `execve` | 59 | 🟡 | Static ELF via Gofer and in-process trampoline; no native exec. |
| `wait4`, `waitid`, `exit`, `exit_group` | 61, 247, 60, 231 | 🔁 | Real parent/child relationships and exit-status encoding; exit drops tracked tasks. |
| `kill`, `tkill`, `tgkill` | 62, 200, 234 | 🟡 | Virtual dispositions for tracked tasks; caught signals delivered at notification boundaries. |
| `rt_sigaction`, `rt_sigprocmask`, `rt_sigpending` | 13, 14, 127 | 🟡 | Native x86-64 wire layout, toy per-process signal state. |
| `rt_sigreturn` | 15 | 🔁 | Kernel restores its own unmodified context. |
| `rt_sigsuspend`, `sigaltstack` | 130, 131 | 🟡 | Suspend occupies a worker; alternate-stack metadata is stored but not used for delivery. |
| `pipe`, `pipe2`, `dup`, `dup2`, `dup3`, `fcntl` | 22, 293, 32, 33, 292, 72 | 🟡 | Reference-counted pipe ends and Gofer descriptions across fork and dup; status flags per slot, no actual advisory locks. |
| `eventfd2`, `timerfd_create`, `timerfd_settime`, `timerfd_gettime`, `signalfd4` | 290, 283, 286, 287, 289 | 🟡 | Sentry counters, lazy expiry, one pending signal per read; no complete timer clock/flag support. |
| `epoll_create1`, `epoll_ctl`, `epoll_wait`, `epoll_pwait`, `accept4` | 291, 233, 232, 281, 288 | 🟡 | Level-triggered server verified; approximate edge tracking, one-shot supported, `epoll_pwait` mask ignored. |
| `chdir`, `fchdir`, `getcwd`, `umask`, `ioctl` | 80, 81, 79, 95, 16 | 🟡 | Virtual cwd and umask; narrow ioctl subset. |
| `/proc` and `/sys` through `openat`, `read`, `fstat`, `readlinkat` | 257, 0, 5, 267 | 🟡 | Synthetic read-only files; see the [Stage 4 design notes](design/stage-4-boundaries.md). |

## Stage 3 coverage (additions)

| Syscall | x86_64 nr | Status | Notes |
|---|---|---|---|
| `socket` | 41 | ✅ | AF_INET only (`EAFNOSUPPORT` otherwise); `SOCK_STREAM`/`SOCK_DGRAM`; `SOCK_NONBLOCK` honored. |
| `bind` | 49 | ✅ | TCP records the port (bound at listen); UDP binds immediately (port 0 → ephemeral). |
| `listen` | 50 | 🟡 | Backlog ignored: smoltcp queues one pending connection per listener. |
| `connect` | 42 | ✅ | Blocking (20s cap) or `EINPROGRESS` on non-blocking sockets; completion via `poll` + `SO_ERROR`. |
| `accept` | 43 | ✅ | The established smoltcp socket moves to the new fd; a fresh listener replaces it. Blocking or `EAGAIN`. |
| `sendto`, `send`, `write`-on-socket | 44 | ✅ | TCP partial sends; UDP auto-binds ephemeral; `EISCONN` on TCP+dest. |
| `recvfrom`, `recv`, `read`-on-socket | 45 | ✅ | TCP EOF → 0; UDP reports source; `MSG_DONTWAIT` → `EAGAIN`. |
| `sendmsg` | 46 | 🟡 | Iovecs + address; ancillary data refused (`EOPNOTSUPP`). Fully virtualized since the handoff moved to `pidfd_getfd`. |
| `recvmsg` | 47 | 🟡 | Iovec scatter, UDP source in `msg_name`, `msg_flags`=0; no ancillary data. |
| `shutdown` | 48 | 🟡 | SHUT_WR/SHUT_RDWR send FIN; SHUT_RD is a local no-op. |
| `getsockname`, `getpeername` | 51, 52 | ✅ | From smoltcp endpoints; `ENOTCONN` when unconnected. |
| `setsockopt` | 54 | 🟡 | Accepted as no-ops (documented). |
| `getsockopt` | 55 | 🟡 | `SO_ERROR` (async-connect channel, clears on read) and `SO_TYPE`; rest `ENOPROTOOPT`. |
| `poll` | 7 | ✅ | Aggregates sockets (smoltcp readiness), files (always ready), stdio (native poll). |
| `ppoll` | 271 | ✅ | Timespec timeout; sigmask ignored until Stage 4 signals. |

## Stage 2 coverage (additions)

| Syscall | x86_64 nr | Status | Notes |
|---|---|---|---|
| `openat` | 257 | ✅ | Virtual path resolution (cwd, `.`/`..`) in the Sentry; confined open in the Gofer via `openat2(RESOLVE_IN_ROOT \| RESOLVE_NO_MAGICLINKS)`. `O_CREAT` etc. pass through. |
| `read` | 0 | ✅ | Gofer `Tread` (positioned) for files; supervisor's own fd for stdio. Directories → `EISDIR`. |
| `close` | 3 | ✅ | Gofer `Tclunk` for Gofer fds; stdio entries just leave the virtual table; the child's real pre-jump fds get CONTINUE. Left the filter allow-list this stage. |
| `getdents64` | 217 | ✅ | Gofer proxies raw host `linux_dirent64` records (already the child's ABI); the Sentry tracks the `d_off` resume cookie per fd. |
| `lseek` | 8 | ✅ | Sentry-side offset bookkeeping (9P reads are positioned); `SEEK_END` via `Tgetattr`; `lseek(dir,0,SET)` = rewinddir; stdio → `ESPIPE`. |
| `fstat` | 5 | ✅ | Extended: Gofer fds stat via `Tgetattr` (raw `struct stat` passthrough); stdio unchanged. |
| `newfstatat` | 262 | ✅ | `AT_EMPTY_PATH` → fstat; path form → `Tgetattr` by path (`AT_SYMLINK_NOFOLLOW` honored). |
| `readlink`, `readlinkat` | 89, 267 | ✅ | Gofer `Treadlink` (O_PATH + `readlinkat(fd, "")` — never follows the link). |
| `access`, `faccessat`, `faccessat2` | 21, 269, 439 | ✅ | Gofer `Taccess` via `faccessat2` on an `O_PATH` handle (`faccessat2`'s flag argument is ignored for now — documented). |
| `mkdirat` | 258 | ✅ | Confine-the-parent: `openat2(O_PATH|O_DIRECTORY)` on the parent, then `mkdirat(basename)`. |
| `unlinkat` | 263 | ✅ | Same pattern; `AT_REMOVEDIR` honored (rmdir). |
| file `mmap` | 9 | ⬜ | Still `ENODEV` — file mappings need page-cache design, a later stage. |
| `statx` | 332 | ⬜ | Default `ENOSYS` arm. |

## Stage 1 coverage

| Syscall | x86_64 nr | Status | Notes |
|---|---|---|---|
| `write` | 1 | ✅ | Supervisor reads the child buffer (`process_vm_readv`) and writes to its identically-numbered fd. Valid while the fd table is "inherited stdio only" (fds 0–2; others → `EBADF`). |
| `writev` | 20 | ✅ | Same fd rule; gathers the child's iovecs into one host `writev`. |
| `fstat` | 5 | ✅ | Supervisor `fstat`s its own fd (0–2) and copies the 144-byte `struct stat` into the child. Landed early because glibc stdio requires it. |
| `newfstatat` | 262 | 🟡 | Only `AT_EMPTY_PATH` with an empty path (= `fstat`). Path resolution is Stage 2. |
| `brk` | 12 | ✅ | Virtualized by the `BrkTracker` over the pre-mapped brk arena; follows the kernel contract (returns current break on failure, never errno). |
| `mmap` | 9 | 🟡 | Anonymous private mappings served from the pre-mapped arena (first-fit free list). File mappings → `ENODEV` (Stage 2); `PROT_EXEC` → `EPERM` (W^X policy); `MAP_FIXED` only inside the arena. |
| `munmap` | 11 | 🟡 | Arena ranges: virtual free (coalescing free list). Non-arena ranges: 🔁 CONTINUE. Partial arena overlaps → `EINVAL`. |
| `mprotect` | 10 | 🟡 | 🔁 CONTINUE, but adding `PROT_EXEC` to arena pages is denied (W^X policy). |
| `exit`, `exit_group` | 60, 231 | 🔁 | Must end the calling thread/process; CONTINUE. Stage 4 keeps CONTINUE but adds exit-status virtualization. |
| `arch_prctl` | 158 | 🔁 | `ARCH_SET_FS` installs TLS in the calling thread — cannot be done remotely. |
| `set_tid_address` | 218 | 🔁 | Per-thread kernel bookkeeping. Stage 4 virtualizes with the thread model. |
| `set_robust_list` | 273 | 🔁 | Same as above. |
| `rseq` | 334 | 🔁 | Same as above. |
| `getpid`, `gettid`, `getppid` | 39, 186, 110 | 🔁 | Real ids, including in Stage 4. |
| `getuid`, `geteuid`, `getgid`, `getegid` | 102–108 | 🔁 | Transparent; user-namespace virtualization is future work. |
| `uname` | 63 | 🔁 | Transparent; Stage 5 serves a virtual utsname. |
| `getrandom` | 318 | 🔁 | Transparent; Stage 5 virtualizes randomness/time. |
| `clock_gettime` | 228 | 🔁 | Reached only because the loader provides no vDSO (`AT_SYSINFO_EHDR`); Stage 5. |
| `prlimit64` | 302 | 🔁 | Transparent read of real limits. |
| everything else | — | ⬜ | Default arm: `ENOSYS` + trace line. `readlink` (`/proc/self/exe` probe) is knowingly refused — static glibc tolerates it. |

## Known gaps carried forward

- **fd identity for stdio**: fds 0–2 are still serviced by the supervisor's
  identically-numbered fds. True only because the sandbox inherits exactly
  those; a future stage should route stdio through explicit entries.
- **Virtual normalization precedes symlink expansion**: `open("link/..")`
  resolves `..` against the link's location, not its target (stock Linux
  does the opposite). Confinement is unaffected (the Gofer's
  `RESOLVE_IN_ROOT` is the enforcement layer); full component-wise walking
  arrives with the real VFS.
- **The Gofer process is not itself sandboxed** (no chroot/namespaces —
  unprivileged Microvisor can't). Its attack surface is one file; gVisor
  strips its gofer's mount namespace via the privileged `runsc`.
- **x32 ABI leak** (from Stage 0, still open): x32 syscalls fall through to
  USER_NOTIF and are refused as unknown numbers — fail closed, but should
  become an explicit arch check.
- **TOCTOU on child memory**: `process_vm_readv` copies race with a
  (future) multi-threaded child. Safe today (single-threaded, blocked);
  Stage 4 must revisit.
- **Arenas never shrink**: `munmap` in the arena updates only the free
  list; pages stay mapped. Toy scope, documented in `sentry::mem`.
- **Grandchild lifetime**: catchable CLI signals trigger process-group cleanup.
  `SIGKILL` of the supervisor does not guarantee descendant cleanup.
