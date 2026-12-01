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
/// `poll(fds, nfds, timeout)` — Stage 3 aggregates sockets, files, and stdio.
pub const SYS_POLL: i32 = 7;
/// `ioctl(fd, request, ...)` — trapped so unknown ioctls get a clean ENOSYS
/// instead of executing against a host fd the sandbox should not own.
pub const SYS_IOCTL: i32 = 16;
/// `writev(fd, struct iovec *, iovcnt)`
pub const SYS_WRITEV: i32 = 20;
/// `access(path, mode)` — legacy form of `faccessat(AT_FDCWD, ...)`.
pub const SYS_ACCESS: i32 = 21;
/// `getpid()`
pub const SYS_GETPID: i32 = 39;
/// `socket(domain, type, protocol)` — Stage 3: AF_INET only, via the netstack.
pub const SYS_SOCKET: i32 = 41;
/// `connect(sockfd, addr, len)`
pub const SYS_CONNECT: i32 = 42;
/// `accept(sockfd, addr, len)`
pub const SYS_ACCEPT: i32 = 43;
/// `sendto(sockfd, buf, len, flags, dest, addrlen)`
pub const SYS_SENDTO: i32 = 44;
/// `recvfrom(sockfd, buf, len, flags, src, addrlen)`
pub const SYS_RECVFROM: i32 = 45;
/// `sendmsg(sockfd, msghdr, flags)` — fully virtualized since Stage 3 (the
/// fd handoff that once required allow-listing it uses `pidfd_getfd` now).
pub const SYS_SENDMSG: i32 = 46;
/// `recvmsg(sockfd, msghdr, flags)`
pub const SYS_RECVMSG: i32 = 47;
/// `shutdown(sockfd, how)`
pub const SYS_SHUTDOWN: i32 = 48;
/// `bind(sockfd, addr, len)`
pub const SYS_BIND: i32 = 49;
/// `listen(sockfd, backlog)`
pub const SYS_LISTEN: i32 = 50;
/// `getsockname(sockfd, addr, len)` / `getpeername(sockfd, addr, len)`
pub const SYS_GETSOCKNAME: i32 = 51;
pub const SYS_GETPEERNAME: i32 = 52;
/// `setsockopt` / `getsockopt` (minimal subset: SO_ERROR, SO_TYPE)
pub const SYS_SETSOCKOPT: i32 = 54;
pub const SYS_GETSOCKOPT: i32 = 55;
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
/// `ppoll(fds, nfds, timeout_ts, sigmask, sigsetsize)` — what glibc's
/// `poll(3)` actually invokes.
pub const SYS_PPOLL: i32 = 271;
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

// ---------------------------------------------------------------------------
// Stage 4: processes, signals, and the pollable-fd family
// ---------------------------------------------------------------------------

/// `clone(flags, stack, ptid, ctid, tls)` — process/thread creation. Stage 4:
/// the kernel performs the real clone (CONTINUE) while the Sentry snapshots
/// the virtual state (fd table, memory tracker, signals) for the child to
/// claim on its first notification.
pub const SYS_CLONE: i32 = 56;
/// `fork()` — legacy clone; same Stage 4 handling as `clone`.
pub const SYS_FORK: i32 = 57;
/// `vfork()` — clone sharing the parent's address space. Stage 4 continues
/// it and documents the resulting serialization (see the stage doc).
pub const SYS_VFORK: i32 = 58;
/// `execve(path, argv, envp)` — Stage 4: the Sentry stages the resolved ELF
/// in a shared region and the in-process trampoline loads it (never a real
/// host exec, so the Gofer confinement holds and the filter survives).
pub const SYS_EXECVE: i32 = 59;
/// `wait4(pid, status, options, rusage)` — Stage 4: pure CONTINUE; the
/// real parent/child relationship makes the kernel reap correctly.
pub const SYS_WAIT4: i32 = 61;
/// `kill(pid, sig)` — virtual: validated against the task table, recorded
/// pending, delivered via the trampoline on the target's next trapped call.
pub const SYS_KILL: i32 = 62;
/// `dup(fd)` / `dup2(old, new)` / `dup3(old, new, flags)`.
pub const SYS_DUP: i32 = 32;
pub const SYS_DUP2: i32 = 33;
pub const SYS_DUP3: i32 = 292;
/// `pipe(fds[2])` / `pipe2(fds[2], flags)` — Stage 4: a Sentry-side byte
/// queue shared between the two ends (and across fork).
pub const SYS_PIPE: i32 = 22;
pub const SYS_PIPE2: i32 = 293;
/// `fcntl(fd, cmd, arg)`.
pub const SYS_FCNTL: i32 = 72;
/// `chdir(path)` / `fchdir(fd)` — virtual cwd bookkeeping (the cwd is a
/// Sentry-side path; the Gofer validates it exists).
pub const SYS_CHDIR: i32 = 80;
pub const SYS_FCHDIR: i32 = 81;
/// `getcwd(buf, size)` — synthesizes the virtual cwd.
pub const SYS_GETCWD: i32 = 79;
/// `umask(mask)` — per-process virtual mode mask.
pub const SYS_UMASK: i32 = 95;
/// `rt_sigaction(signo, act, oldact, sigsetsize)`.
pub const SYS_RT_SIGACTION: i32 = 13;
/// `rt_sigprocmask(how, set, oldset, sigsetsize)`.
pub const SYS_RT_SIGPROCMASK: i32 = 14;
/// `rt_sigreturn()` — must really restore the (Sentry-constructed) frame,
/// so it is CONTINUE'd; the trampoline's restorer stub invokes it.
pub const SYS_RT_SIGRETURN: i32 = 15;
/// `rt_sigpending(set)`.
pub const SYS_RT_SIGPENDING: i32 = 127;
/// `rt_sigsuspend(mask, sigsetsize)`.
pub const SYS_RT_SIGSUSPEND: i32 = 130;
/// `sigaltstack(ss, old_ss)` — stored for the trampoline (basic support).
pub const SYS_SIGALTSTACK: i32 = 131;
/// `tkill(tid, sig)` / `tgkill(tgid, tid, sig)` — like `kill`, targeted.
pub const SYS_TKILL: i32 = 200;
pub const SYS_TGKILL: i32 = 234;
/// `getpgid(pid)` / `setpgid(pid, pgid)` — CONTINUE (real process groups).
pub const SYS_GETPGID: i32 = 121;
pub const SYS_SETPGID: i32 = 109;
/// `setsid()` — CONTINUE.
pub const SYS_SETSID: i32 = 112;
/// `getsid(pid)` — CONTINUE.
pub const SYS_GETSID: i32 = 124;
/// `epoll_create1(flags)`.
pub const SYS_EPOLL_CREATE1: i32 = 291;
/// `epoll_ctl(epfd, op, fd, event)`.
pub const SYS_EPOLL_CTL: i32 = 233;
/// `epoll_wait(epfd, events, maxevents, timeout)`.
pub const SYS_EPOLL_WAIT: i32 = 232;
/// `epoll_pwait(...)` — same as `epoll_wait` (sigmask ignored, like ppoll).
pub const SYS_EPOLL_PWAIT: i32 = 281;
/// `eventfd2(initval, flags)`.
pub const SYS_EVENTFD2: i32 = 290;
/// `timerfd_create(clockid, flags)`.
pub const SYS_TIMERFD_CREATE: i32 = 283;
/// `timerfd_settime(fd, flags, new, old)`.
pub const SYS_TIMERFD_SETTIME: i32 = 286;
/// `timerfd_gettime(fd, cur)`.
pub const SYS_TIMERFD_GETTIME: i32 = 287;
/// `signalfd4(fd, mask, flags)` — reads the process's pending signal set.
pub const SYS_SIGNALFD4: i32 = 289;
/// `accept4(fd, addr, len, flags)` — accept + `SOCK_NONBLOCK`/`SOCK_CLOEXEC`.
pub const SYS_ACCEPT4: i32 = 288;
/// `clone3(args, size)` — refused `ENOSYS` (glibc falls back to `clone`).
pub const SYS_CLONE3: i32 = 435;
/// `waitid(which, pid, infop, options, rusage)` — CONTINUE like wait4.
pub const SYS_WAITID: i32 = 247;
// (`exit` nr 60 is defined above; grouped with the Stage 4 process calls.)

// ---------------------------------------------------------------------------
// Stage 4 pass-through additions (timekeeping stays real until Stage 5's
// time virtualization; sleeping is thread-local so CONTINUE is exact).
// ---------------------------------------------------------------------------

/// `nanosleep(req, rem)` — pass-through.
pub const SYS_NANOSLEEP: i32 = 230;
/// `clock_nanosleep(clk, flags, req, rem)` — pass-through.
pub const SYS_CLOCK_NANOSLEEP: i32 = 243;
/// `sched_yield()` — pass-through.
pub const SYS_SCHED_YIELD: i32 = 24;
/// `gettimeofday(tv, tz)` — pass-through.
pub const SYS_GETTIMEOFDAY: i32 = 96;
/// `times(buf)` — pass-through.
pub const SYS_TIMES: i32 = 100;
/// `getrusage(who, buf)` — pass-through.
pub const SYS_GETRUSAGE: i32 = 98;
