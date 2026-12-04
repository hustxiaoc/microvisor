//! x86_64 syscall numbers (`asm/unistd_64.h`).
//!
//! Only the numbers Avisor actually dispatches are defined here; the
//! default dispatch arm answers everything else with `ENOSYS` and a trace
//! line, which is how we discover what to add next (run the fixture, read
//! the trace, extend the table).

/// `read(fd, buf, count)` — virtualized in Stage 2 (Gofer `Tread` for files,
/// supervisor's own fd for inherited stdio).
pub const SYS_READ: i32 = 0;
/// `stat(path, struct stat *)` — legacy form of `newfstatat(AT_FDCWD, ...)`;
/// musl's `stat(3)` lands here.
pub const SYS_STAT: i32 = 4;
/// `lstat(path, struct stat *)` — legacy `newfstatat` with NOFOLLOW.
pub const SYS_LSTAT: i32 = 6;
/// `open(path, flags, mode)` — legacy form of `openat(AT_FDCWD, ...)`;
/// musl's `open(3)` lands here.
pub const SYS_OPEN: i32 = 2;
/// `creat(path, mode)` — `open(path, O_WRONLY|O_CREAT|O_TRUNC, mode)`.
pub const SYS_CREAT: i32 = 85;
/// `write(fd, buf, count)`
pub const SYS_WRITE: i32 = 1;
/// `close(fd)` — virtualized in Stage 2 (Gofer `Tclunk` for Gofer-backed fds).
pub const SYS_CLOSE: i32 = 3;
/// `close_range(first, last, flags)` — closes or marks a virtual fd range.
pub const SYS_CLOSE_RANGE: i32 = 436;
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
/// `getitimer(which, current)` — read a process interval timer.
pub const SYS_GETITIMER: i32 = 36;
/// `setitimer(which, new, old)` — arm or disarm a process interval timer.
pub const SYS_SETITIMER: i32 = 38;
/// `getpid()`
pub const SYS_GETPID: i32 = 39;
/// `socket(domain, type, protocol)` — Internet families use the netstack.
pub const SYS_SOCKET: i32 = 41;
/// `socketpair(2)` on Linux x86_64.
pub const SYS_SOCKETPAIR: i32 = 53;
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
/// `sendmmsg(sockfd, mmsghdr[], vlen, flags)` — batched `sendmsg(2)`.
pub const SYS_SENDMMSG: i32 = 307;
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
/// `sethostname(name, len)` / `setdomainname(name, len)` — virtualized by
/// the Sentry against the container's identity (Stage 16), never passed to
/// the host (a real one would need CAP_SYS_ADMIN over the host's UTS ns).
pub const SYS_SETHOSTNAME: i32 = 170;
pub const SYS_SETDOMAINNAME: i32 = 171;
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
/// `timer_create(clockid, sigevent, timerid)` — create a process-owned
/// POSIX timer that notifies through the virtual signal subsystem.
pub const SYS_TIMER_CREATE: i32 = 222;
/// `timer_settime(timerid, flags, new, old)` — arm or disarm a POSIX timer.
pub const SYS_TIMER_SETTIME: i32 = 223;
/// `timer_gettime(timerid, current)` — read a POSIX timer's current arm.
pub const SYS_TIMER_GETTIME: i32 = 224;
/// `timer_getoverrun(timerid)` — report coalesced expiration overruns.
pub const SYS_TIMER_GETOVERRUN: i32 = 225;
/// `timer_delete(timerid)` — delete a process-owned POSIX timer.
pub const SYS_TIMER_DELETE: i32 = 226;
/// `set_robust_list(head, len)` — per-thread futex death notification list.
pub const SYS_SET_ROBUST_LIST: i32 = 273;
/// `futex(uaddr, op, val, timeout, uaddr2, val3)` — synchronization on a
/// user-space word (`man 2 futex`).
pub const SYS_FUTEX: i32 = 202;
/// `rseq(area, len, flags, sig)` — restartable-sequences registration; glibc
/// ≥ 2.35 performs it during startup.
pub const SYS_RSEQ: i32 = 334;
/// `getrandom(buf, len, flags)` — Stage 5: served from the Sentry's
/// per-sandbox PRNG (seeded once from the host at spawn), never forwarded
/// to the host pool per call.
pub const SYS_GETRANDOM: i32 = 318;
/// `clock_gettime(clk, ts)` — Stage 5: answered from the virtual clocks
/// (rebased MONOTONIC/BOOTTIME, /proc-based CPU clocks, realtime passthrough).
pub const SYS_CLOCK_GETTIME: i32 = 228;
/// `clock_getres(clk, res)` — Stage 5: 1ns on every served clock.
pub const SYS_CLOCK_GETRES: i32 = 229;
/// `time(tloc)` — Stage 5: realtime seconds through the virtual clocks.
pub const SYS_TIME: i32 = 201;
/// `gettimeofday(tv, tz)` — Stage 5: realtime microseconds, tz ignored.
pub const SYS_GETTIMEOFDAY: i32 = 96;
/// `nanosleep(req, rem)` — Stage 5: Sentry-side sliced sleep, interruptible
/// by caught signals (EINTR + rem), replacing the Stage 4 CONTINUE.
/// (The constant was once mistranscribed from the i386 table as 230 —
/// glibc's clock_nanosleep happened to land on it, masking the bug until
/// busybox's static `sleep` issued the real nr 35.)
pub const SYS_NANOSLEEP: i32 = 35;
/// `clock_nanosleep(clk, flags, req, rem)` — Stage 5: like `nanosleep`,
/// plus TIMER_ABSTIME against REALTIME/MONOTONIC.
pub const SYS_CLOCK_NANOSLEEP: i32 = 230;
/// `ppoll(fds, nfds, timeout_ts, sigmask, sigsetsize)` — what glibc's
/// `poll(3)` actually invokes.
pub const SYS_PPOLL: i32 = 271;
/// `readlink(path, buf, size)` — legacy form of `readlinkat(AT_FDCWD, ...)`.
pub const SYS_READLINK: i32 = 89;
/// `newfstatat(dirfd, path, stat, flags)` — the modern stat variant.
pub const SYS_NEWFSTATAT: i32 = 262;
/// `prlimit64(pid, res, new, old)` — glibc queries stack rlimit at startup.
pub const SYS_PRLIMIT64: i32 = 302;
/// `statfs(path, struct statfs *)` — filesystem capacity for a path.
pub const SYS_STATFS: i32 = 137;
/// `fstatfs(fd, struct statfs *)` — filesystem capacity for an open file.
pub const SYS_FSTATFS: i32 = 138;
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
/// `vfork()` — process creation with parent suspension. Avisor executes it as
/// a host fork because its in-process exec cannot release a real vfork parent;
/// guest PID and wait semantics remain virtualized (see the stage design).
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
/// `rt_sigtimedwait(set, info, timeout, sigsetsize)`.
pub const SYS_RT_SIGTIMEDWAIT: i32 = 128;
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
/// `getpgrp()` — the caller's process group (= `getpgid(0)`); CONTINUE.
pub const SYS_GETPGRP: i32 = 111;
/// `setsid()` — CONTINUE.
pub const SYS_SETSID: i32 = 112;
/// `getsid(pid)` — CONTINUE.
pub const SYS_GETSID: i32 = 124;
/// `epoll_create1(flags)`.
pub const SYS_EPOLL_CREATE1: i32 = 291;
/// `epoll_create(size)` — the legacy pre-`epoll_create1` interface (still
/// used by e.g. redis's ae event loop); `size > 0` is validated per
/// `man 2 epoll_create` and then ignored, exactly like modern kernels.
pub const SYS_EPOLL_CREATE: i32 = 213;
/// `epoll_ctl(epfd, op, fd, event)`.
pub const SYS_EPOLL_CTL: i32 = 233;
/// `epoll_wait(epfd, events, maxevents, timeout)`.
pub const SYS_EPOLL_WAIT: i32 = 232;
/// `epoll_pwait(epfd, events, maxevents, timeout_ms, sigmask, sigsetsize)`
/// — `epoll_wait` with a temporary signal mask (Stage 24).
pub const SYS_EPOLL_PWAIT: i32 = 281;
/// `epoll_pwait2(epfd, events, maxevents, timeout_ts, sigmask, sigsetsize)`
/// — `epoll_pwait` with a relative timespec timeout (kernel 5.11+).
pub const SYS_EPOLL_PWAIT2: i32 = 441;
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
/// `clone3(args, size)` — lifecycle-traced for virtual PID translation.
pub const SYS_CLONE3: i32 = 435;
/// `waitid(which, pid, infop, options, rusage)` — CONTINUE like wait4.
pub const SYS_WAITID: i32 = 247;
// (`exit` nr 60 is defined above; grouped with the Stage 4 process calls.)

// ---------------------------------------------------------------------------
// Stage 4 pass-through additions (timekeeping stays real until Stage 5's
// time virtualization; sleeping is thread-local so CONTINUE is exact).
// ---------------------------------------------------------------------------

/// `sched_yield()` — pass-through.
pub const SYS_SCHED_YIELD: i32 = 24;
/// `times(buf)` — pass-through.
pub const SYS_TIMES: i32 = 100;
/// `getrusage(who, buf)` — pass-through.
pub const SYS_GETRUSAGE: i32 = 98;
// (`nanosleep` 230 / `clock_nanosleep` 243 moved to the Stage 5 virtual
// group: sleeps are Sentry-side so caught signals can interrupt them.)

// ---------------------------------------------------------------------------
// Stage 5: mutating file surface + statx (numbers per asm/unistd_64.h)
// ---------------------------------------------------------------------------

/// `fsync(fd)` — Stage 5: Gofer fid sync; stdio/pre-jump CONTINUE.
pub const SYS_FSYNC: i32 = 74;
/// `fdatasync(fd)` — Stage 5: like `fsync`, data-only.
pub const SYS_FDATASYNC: i32 = 75;
/// `truncate(path, len)` — Stage 5: path-based size setattr via the Gofer.
pub const SYS_TRUNCATE: i32 = 76;
/// `ftruncate(fd, len)` — Stage 5: fid-based size setattr.
pub const SYS_FTRUNCATE: i32 = 77;
/// `rename(old, new)` — legacy form of `renameat`.
pub const SYS_RENAME: i32 = 82;
/// `symlink(target, path)` — legacy form of `symlinkat`.
pub const SYS_SYMLINK: i32 = 88;
/// `chmod(path, mode)` — legacy form of `fchmodat2`; never applies the umask.
pub const SYS_CHMOD: i32 = 90;
/// `fchmod(fd, mode)` — fid-based mode setattr.
pub const SYS_FCHMOD: i32 = 91;
/// `chown(path, uid, gid)` — `fchownat` without NOFOLLOW.
pub const SYS_CHOWN: i32 = 92;
/// `fchown(fd, uid, gid)` — fid-based uid/gid setattr.
pub const SYS_FCHOWN: i32 = 93;
/// `lchown(path, uid, gid)` — `fchownat` + `AT_SYMLINK_NOFOLLOW`.
pub const SYS_LCHOWN: i32 = 94;
/// `getxattr(path, name, value, size)` — Avisor currently reports the
/// filesystem capability as unsupported rather than leaking host xattrs.
pub const SYS_GETXATTR: i32 = 191;
/// `lgetxattr(path, name, value, size)` — no-follow xattr query.
pub const SYS_LGETXATTR: i32 = 192;
/// `fgetxattr(fd, name, value, size)` — descriptor xattr query.
pub const SYS_FGETXATTR: i32 = 193;
/// `listxattr(path, list, size)` — enumerate attribute names.
pub const SYS_LISTXATTR: i32 = 194;
/// `llistxattr(path, list, size)` — no-follow attribute enumeration.
pub const SYS_LLISTXATTR: i32 = 195;
/// `flistxattr(fd, list, size)` — descriptor attribute enumeration.
pub const SYS_FLISTXATTR: i32 = 196;
/// `fchownat(dirfd, path, uid, gid, flags)`.
pub const SYS_FCHOWNAT: i32 = 260;
/// `utimes(path, timeval[2])` — path timestamp update through the Gofer.
pub const SYS_UTIMES: i32 = 235;
/// `utimensat(dirfd, path, timespec[2], flags)` — nanosecond path timestamps.
pub const SYS_UTIMENSAT: i32 = 280;
/// `renameat(olddirfd, old, newdirfd, new)`.
pub const SYS_RENAMEAT: i32 = 264;
/// `symlinkat(target, dirfd, path)`.
pub const SYS_SYMLINKAT: i32 = 266;
/// `fchmodat(dirfd, path, mode)` — flags are ignored (documented), like the
/// Gofer's own faccessat2 handling; glibc ≥ 2.40 uses `fchmodat2`.
pub const SYS_FCHMODAT: i32 = 268;
/// `renameat2(..., flags)` — RENAME_NOREPLACE/EXCHANGE/WHITEOUT pass through.
pub const SYS_RENAMEAT2: i32 = 316;
/// `statx(dirfd, path, flags, mask, struct statx *)` — BASIC_STATS subset.
pub const SYS_STATX: i32 = 332;
/// `fchmodat2(dirfd, path, mode, flags)` — glibc ≥ 2.40's chmod entry.
pub const SYS_FCHMODAT2: i32 = 452;
/// `syncfs(fd)` — Stage 5: answered as a global flush (sync(2)).
pub const SYS_SYNCFS: i32 = 306;

// ---------------------------------------------------------------------------
// Stage 5: legacy path forms, process-misc, and the top-200 sweep
// ---------------------------------------------------------------------------

/// `readv(fd, iov, iovcnt)` — Stage 5: per-iovec reads with the kernel's
/// short-read stop rule.
pub const SYS_READV: i32 = 19;
/// `pread64(fd, buf, count, pos)` — positioned read (9P is positioned
/// natively, so the Sentry skips the cursor).
pub const SYS_PREAD64: i32 = 17;
/// `pwrite64(fd, buf, count, pos)` — positioned write.
pub const SYS_PWRITE64: i32 = 18;
/// `select(nfds, rfds, wfds, efds, timeout)` — Stage 5: translated onto the
/// poll readiness core.
pub const SYS_SELECT: i32 = 23;
/// `pselect6(...)` — like `select`, timespec timeout; sigmask ignored (the
/// ppoll caveat).
pub const SYS_PSELECT6: i32 = 270;
/// `mremap(old, old_len, new_len, flags, new_addr)` — Stage 5: arena
/// shrink/grow/move.
pub const SYS_MREMAP: i32 = 25;
/// `msync(addr, len, flags)` — Stage 5: no-op success (arena pages are
/// anonymous; there is nothing to flush).
pub const SYS_MSYNC: i32 = 26;
/// `madvise(addr, len, advice)` — Stage 5: no-op success (documented).
pub const SYS_MADVISE: i32 = 28;
/// `fadvise64(fd, off, len, advice)` — Stage 5: no-op success (documented).
pub const SYS_FADVISE64: i32 = 221;
/// `flock(fd, op)` — Stage 5: no-op success, consistent with the stubbed
/// fcntl advisory locks (documented divergence).
pub const SYS_FLOCK: i32 = 73;
/// `mkdir(path, mode)` — legacy form of `mkdirat`.
pub const SYS_MKDIR: i32 = 83;
/// `rmdir(path)` — `unlinkat` with `AT_REMOVEDIR`.
pub const SYS_RMDIR: i32 = 84;
/// `link(old, new)` — legacy form of `linkat` (hard links via the Gofer).
pub const SYS_LINK: i32 = 86;
/// `unlink(path)` — legacy form of `unlinkat`.
pub const SYS_UNLINK: i32 = 87;
/// `linkat(olddirfd, old, newdirfd, new, flags)`.
pub const SYS_LINKAT: i32 = 265;
/// `setuid(uid)` / `setgid(gid)` — Stage 17: virtual credentials (rootless
/// container); the permission rules of `man 2 setuid` apply to the virtual
/// id triple.
pub const SYS_SETUID: i32 = 105;
pub const SYS_SETGID: i32 = 106;
/// `setreuid(ruid, euid)` / `setregid(rgid, egid)`.
pub const SYS_SETREUID: i32 = 113;
pub const SYS_SETREGID: i32 = 114;
/// `setresuid(r, e, s)` / `setresgid(r, e, s)`.
pub const SYS_SETRESUID: i32 = 117;
pub const SYS_SETRESGID: i32 = 119;
/// `getresuid(&r, &e, &s)` / `getresgid(&r, &e, &s)` — Stage 17: the virtual
/// id triples.
pub const SYS_GETRESUID: i32 = 118;
pub const SYS_GETRESGID: i32 = 120;
/// `setfsuid(fsuid)` / `setfsgid(fsgid)` — Stage 17: virtual fs ids; both
/// always succeed and return the previous value (`man 2 setfsuid`).
pub const SYS_SETFSUID: i32 = 122;
pub const SYS_SETFSGID: i32 = 123;
/// `getgroups(size, list)` — Stage 17: the virtual supplementary groups.
pub const SYS_GETGROUPS: i32 = 115;
/// `setgroups(size, list)` — Stage 17: root-only, replaces the virtual list.
pub const SYS_SETGROUPS: i32 = 116;
/// `sysinfo(info)` — Stage 5: virtual (sandbox uptime, host-derived memory).
pub const SYS_SYSINFO: i32 = 99;
/// `getrlimit(res, old)` / `setrlimit(res, new)` — the per-process virtual
/// rlimit table (`prlimit64` is the same table with an explicit pid).
pub const SYS_GETRLIMIT: i32 = 97;
pub const SYS_SETRLIMIT: i32 = 160;
/// `prctl(option, ...)` — Stage 5: name, dumpable, seccomp-mode, no_new_privs.
pub const SYS_PRCTL: i32 = 157;
/// `sched_setparam` / `sched_getparam` — Stage 5: SCHED_OTHER stubs.
pub const SYS_SCHED_SETPARAM: i32 = 142;
pub const SYS_SCHED_GETPARAM: i32 = 143;
/// `sched_setscheduler` / `sched_getscheduler` — Stage 5: SCHED_OTHER stubs.
pub const SYS_SCHED_SETSCHEDULER: i32 = 144;
pub const SYS_SCHED_GETSCHEDULER: i32 = 145;
/// `capget(hdr, data)` / `capset(hdr, data)` — Stage 5: report/accept an
/// all-zero capability set (the sandbox holds no capabilities).
pub const SYS_CAPGET: i32 = 125;
pub const SYS_CAPSET: i32 = 126;
/// `getpriority(which, who)` / `setpriority(...)` — Stage 5: 0 / no-op.
pub const SYS_GETPRIORITY: i32 = 140;
pub const SYS_SETPRIORITY: i32 = 141;
/// `sched_setaffinity(pid, size, mask)` / `sched_getaffinity(...)` —
/// Stage 5: report all online CPUs; setting is a validated no-op.
pub const SYS_SCHED_SETAFFINITY: i32 = 203;
pub const SYS_SCHED_GETAFFINITY: i32 = 204;
/// `getcpu(cpu, node, cache)` — Stage 5: always CPU 0, node 0.
pub const SYS_GETCPU: i32 = 309;
/// `memfd_create(name, flags)` — Stage 5: an anonymous writable MemFile.
pub const SYS_MEMFD_CREATE: i32 = 319;
/// `mount(...)` / `umount2(...)` — refused EPERM, the native answer for an
/// unprivileged caller (gVisor virtualizes tmpfs; we do not — documented).
pub const SYS_MOUNT: i32 = 165;
pub const SYS_UMOUNT2: i32 = 166;
/// `unshare(flags)` / `setns(fd, nstype)` — refused ENOSYS by design
/// (namespaces are the one thing a user-space kernel cannot fake cheaply).
pub const SYS_UNSHARE: i32 = 272;
pub const SYS_SETNS: i32 = 308;
