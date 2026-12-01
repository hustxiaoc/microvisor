//! x86_64 syscall numbers (`asm/unistd_64.h`).
//!
//! Only the numbers Microvisor actually dispatches are defined here; the
//! default dispatch arm answers everything else with `ENOSYS` and a trace
//! line, which is how we discover what to add next (run the fixture, read
//! the trace, extend the table).

/// `read(fd, buf, count)` — not yet virtualized (Stage 2), but defined for
/// completeness of the I/O family.
pub const SYS_READ: i32 = 0;
/// `write(fd, buf, count)`
pub const SYS_WRITE: i32 = 1;
/// `close(fd)`
pub const SYS_CLOSE: i32 = 3;
/// `fstat(fd, struct stat *)` — glibc's stdio calls this on stdout before the
/// first `printf`, so Stage 1 needs a minimal version earlier than planned.
pub const SYS_FSTAT: i32 = 5;
/// `mmap(addr, len, prot, flags, fd, offset)`
pub const SYS_MMAP: i32 = 9;
/// `mprotect(addr, len, prot)`
pub const SYS_MPROTECT: i32 = 10;
/// `munmap(addr, len)`
pub const SYS_MUNMAP: i32 = 11;
/// `brk(addr)`
pub const SYS_BRK: i32 = 12;
/// `ioctl(fd, request, ...)` — trapped so unknown ioctls get a clean ENOSYS
/// instead of executing against a host fd the sandbox should not own.
pub const SYS_IOCTL: i32 = 16;
/// `writev(fd, struct iovec *, iovcnt)`
pub const SYS_WRITEV: i32 = 20;
/// `getpid()`
pub const SYS_GETPID: i32 = 39;
/// `sendmsg(fd, msghdr, flags)` — allow-listed in the sandbox filter for the
/// one-time notification-fd handoff; see `sentry::supervisor`.
pub const SYS_SENDMSG: i32 = 46;
/// `exit(code)` — terminate the calling *thread*.
pub const SYS_EXIT: i32 = 60;
/// `uname(struct utsname *)`
pub const SYS_UNAME: i32 = 63;
/// `getuid()` / `getgid()` / `geteuid()` / `getegid()` / `getppid()`
pub const SYS_GETUID: i32 = 102;
pub const SYS_GETGID: i32 = 104;
pub const SYS_GETEUID: i32 = 107;
pub const SYS_GETEGID: i32 = 108;
pub const SYS_GETPPID: i32 = 110;
/// `arch_prctl(code, addr)` — x86_64-specific; `ARCH_SET_FS` installs the TLS
/// pointer and *must* execute in the sandboxed thread (hence CONTINUE).
pub const SYS_ARCH_PRCTL: i32 = 158;
/// `gettid()`
pub const SYS_GETTID: i32 = 186;
/// `exit_group(code)` — terminate the whole process.
pub const SYS_EXIT_GROUP: i32 = 231;
/// `set_tid_address(int *)` — per-thread kernel bookkeeping (used by glibc to
/// implement thread join); must execute in the calling thread.
pub const SYS_SET_TID_ADDRESS: i32 = 218;
/// `set_robust_list(head, len)` — per-thread futex death notification list.
pub const SYS_SET_ROBUST_LIST: i32 = 273;
/// `rseq(area, len, flags, sig)` — restartable-sequences registration; glibc
/// ≥ 2.35 performs it during startup.
pub const SYS_RSEQ: i32 = 334;
/// `getrandom(buf, len, flags)` — used by some libcs at startup; CONTINUES to
/// the real kernel in Stage 1 (time/randomness virtualization is Stage 5).
pub const SYS_GETRANDOM: i32 = 318;
/// `clock_gettime(clk, ts)` — reached only when no vDSO is present (our
/// loader provides none), so it must be answered.
pub const SYS_CLOCK_GETTIME: i32 = 228;
/// `readlink(path, buf, size)` — static glibc may probe `/proc/self/exe`.
pub const SYS_READLINK: i32 = 89;
/// `newfstatat(dirfd, path, stat, flags)` — the modern stat variant.
pub const SYS_NEWFSTATAT: i32 = 262;
/// `prlimit64(pid, res, new, old)` — glibc queries stack rlimit at startup.
pub const SYS_PRLIMIT64: i32 = 302;
