//! x86_64 syscall numbers (`asm/unistd_64.h`).
//!
//! Only the numbers Microvisor actually dispatches are defined here; the
//! default dispatch arm answers everything else with `ENOSYS` and a trace
//! line, which is how we discover what to add next (run the fixture, read
//! the trace, extend the table).

/// `read(fd, buf, count)` — virtualized in Stage 2 (Gofer `Tread` for files,
/// supervisor's own fd for inherited stdio).
pub const SYS_READ: i32 = 0;
/// `write(fd, buf, count)`
pub const SYS_WRITE: i32 = 1;
/// `close(fd)` — virtualized in Stage 2 (Gofer `Tclunk` for Gofer-backed fds).
pub const SYS_CLOSE: i32 = 3;
/// `lseek(fd, offset, whence)` — pure Sentry-side fd-offset bookkeeping; 9P
/// reads are positioned (`pread`-style), so no Gofer round-trip is needed
/// except `SEEK_END` (file size via `Tgetattr`).
pub const SYS_LSEEK: i32 = 8;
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
/// `access(path, mode)` — legacy form of `faccessat(AT_FDCWD, ...)`.
pub const SYS_ACCESS: i32 = 21;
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
/// `getdents64(fd, dirp, count)` — directory listing; served from Gofer
/// `Treaddir` bytes (host `getdents64` records, which are already in the
/// child's ABI).
pub const SYS_GETDENTS64: i32 = 217;
/// `exit_group(code)` — terminate the whole process.
pub const SYS_EXIT_GROUP: i32 = 231;
/// `openat(dirfd, path, flags, mode)` — the Stage 2 centerpiece.
pub const SYS_OPENAT: i32 = 257;
/// `mkdirat(dirfd, path, mode)`
pub const SYS_MKDIRAT: i32 = 258;
/// `unlinkat(dirfd, path, flags)` — also `rmdir` via `AT_REMOVEDIR`.
pub const SYS_UNLINKAT: i32 = 263;
/// `readlinkat(dirfd, path, buf, bufsiz)`
pub const SYS_READLINKAT: i32 = 267;
/// `faccessat(dirfd, path, mode)`
pub const SYS_FACCESSAT: i32 = 269;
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
/// `readlink(path, buf, size)` — legacy form of `readlinkat(AT_FDCWD, ...)`.
pub const SYS_READLINK: i32 = 89;
/// `newfstatat(dirfd, path, stat, flags)` — the modern stat variant.
pub const SYS_NEWFSTATAT: i32 = 262;
/// `prlimit64(pid, res, new, old)` — glibc queries stack rlimit at startup.
pub const SYS_PRLIMIT64: i32 = 302;
/// `openat2(dirfd, path, open_how, size)` — used *by the Gofer* (never
/// expected from the sandbox) for `RESOLVE_IN_ROOT` confinement.
pub const SYS_OPENAT2: i32 = 437;
/// `faccessat2(dirfd, path, mode, flags)` — modern access(2); glibc's
/// `access()` lands here, and the Gofer uses it on `O_PATH` fds.
pub const SYS_FACCESSAT2: i32 = 439;
