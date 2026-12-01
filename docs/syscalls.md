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
| `getpid`, `gettid`, `getppid` | 39, 186, 110 | 🔁 | Transparent (real ids) in Stage 1; virtual pid namespace arrives in Stage 4. |
| `getuid`, `geteuid`, `getgid`, `getegid` | 102–108 | 🔁 | Transparent; user-namespace virtualization is future work. |
| `uname` | 63 | 🔁 | Transparent; Stage 5 serves a virtual utsname. |
| `getrandom` | 318 | 🔁 | Transparent; Stage 5 virtualizes randomness/time. |
| `clock_gettime` | 228 | 🔁 | Reached only because the loader provides no vDSO (`AT_SYSINFO_EHDR`); Stage 5. |
| `prlimit64` | 302 | 🔁 | Transparent read of real limits. |
| everything else | — | ⬜ | Default arm: `ENOSYS` + trace line. `readlink` (`/proc/self/exe` probe) is knowingly refused — static glibc tolerates it. |

## Known gaps carried forward

- **x32 ABI leak** (from Stage 0, still open): the filter compares raw
  syscall numbers, so x32-ABI syscalls (bit 30 set) fall through — in the
  Stage 1 trap-all filter they fall through to *USER_NOTIF*, where the
  dispatcher refuses them as unknown numbers. Net effect: x32 programs fail
  closed, which is safe but should become an explicit arch check.
- **fd identity assumption**: the supervisor services fd N by using its own
  fd N. True only because the sandbox cannot open anything yet; Stage 2's
  virtual fd table replaces this.
- **TOCTOU on child memory**: `process_vm_readv` copies race with a
  (future) multi-threaded child modifying its buffers mid-service. Safe
  today (single-threaded child, blocked during service); Stage 4 must
  revisit, as gVisor's `HostMemory` rules do.
- **Arenas never shrink**: `munmap` in the arena updates only the free
  list; pages stay mapped. Toy scope, documented in `sentry::mem`.
- **Grandchild lifetime** (from Stage 0): moot in Stage 1 — `clone`/`fork`
  are refused with `ENOSYS`, so no grandchildren exist. Returns in Stage 4.
