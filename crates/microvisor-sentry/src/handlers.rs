//! The syscall dispatch table and the Stage 1–2 handlers.
//!
//! This is the seed of gVisor's
//! [`pkg/sentry/syscalls/linux`](https://github.com/google/gvisor/tree/master/pkg/sentry/syscalls/linux):
//! one explicit `match` from syscall number to handler. Per `AGENTS.md` the
//! table stays an exhaustive, macro-free `match` — every intercepted syscall
//! is one arm, and the default arm is `ENOSYS` plus a trace line, which is
//! also our discovery mechanism for what to implement next.
//!
//! ## The three response strategies
//!
//! 1. **Virtualize** — the Sentry performs the semantics itself: memory
//!    syscalls against the toy allocator, and (new in Stage 2) the whole file
//!    family against the virtual fd table + Gofer. The host kernel never sees
//!    the syscall.
//! 2. **CONTINUE** — thread-local effects (`arch_prctl`, `exit_group`, ...)
//!    execute for real in the child; so do `close`s of the child's few real
//!    pre-jump fds.
//! 3. **Refuse** — everything else gets `ENOSYS`, loudly and traceably.
//!
//! ## Locking discipline
//!
//! The `Kernel` holds three mutexes: `mem` (toy allocator), `fs` (fd table +
//! cwd), `gofer` (9P client). Handlers that need both `fs` and `gofer`
//! always take them in that order (`fs` → `gofer`), never the reverse, so
//! the pool cannot deadlock. (With a single-threaded sandbox only one
//! syscall is outstanding anyway; Stage 4's threads make the discipline
//! load-bearing.)

use std::io;
use std::sync::Mutex;

use microvisor_abi::errno;
use microvisor_abi::syscall::*;
use microvisor_netstack::NetStack;

use crate::child_mem;
use crate::fs::{FdEntry, FsState};
use crate::loader::LoadPlan;
use crate::mem::{Arena, BrkTracker, Range};
use crate::p9client::P9Client;
use crate::seccomp::{Notification, Response};
use crate::trace;

/// The sentry's mutable model of the sandbox's memory.
pub struct ToyMemory {
    /// The program break, backed by the pre-mapped brk arena.
    pub brk: BrkTracker,
    /// The anonymous-mmap free list, backed by the pre-mapped mmap arena.
    pub mmap_arena: Arena,
}

/// The Stage 3 "kernel": everything needed to answer one notification.
///
/// Fields are `pub(crate)` so the socket handlers in `crate::sock` (a second
/// `impl Kernel` block) can reach them.
pub struct Kernel {
    /// PID of the sandboxed child (for `process_vm_*` memory access).
    pub(crate) child_pid: libc::pid_t,
    /// Memory model.
    pub(crate) mem: Mutex<ToyMemory>,
    /// Virtual fd table + cwd.
    pub(crate) fs: Mutex<FsState>,
    /// The Gofer connection (all host file I/O goes through it).
    pub(crate) gofer: Mutex<P9Client>,
    /// The network stack, if the sandbox was started with `--net`.
    pub(crate) net: Mutex<Option<NetStack>>,
}

impl Kernel {
    /// Build the kernel state from the executed load plan, the initial fd
    /// state, a connected Gofer client, and an optional netstack.
    pub fn new(
        child_pid: libc::pid_t,
        plan: LoadPlan,
        fs: FsState,
        gofer: P9Client,
        net: Option<NetStack>,
    ) -> Self {
        let mem = ToyMemory {
            brk: plan.brk,
            mmap_arena: Arena::new(plan.mmap_arena),
        };
        Self {
            child_pid,
            mem: Mutex::new(mem),
            fs: Mutex::new(fs),
            gofer: Mutex::new(gofer),
            net: Mutex::new(net),
        }
    }

    /// Close the Gofer connection (sandbox shutdown: the Gofer sees EOF and
    /// exits, and the supervisor reaps it).
    pub fn close_gofer(&self) {
        self.gofer.lock().unwrap().close();
    }

    /// Route one trapped syscall to its handler. This `match` is the syscall
    /// table; keep it explicit and exhaustive per `AGENTS.md`.
    pub fn dispatch(&self, notif: &Notification) -> Response {
        let a = &notif.data.args;
        let nr = notif.data.nr;
        trace!(
            "syscall {} (nr={}) args=[{:#x}, {:#x}, {:#x}, {:#x}, {:#x}, {:#x}] from pid {}",
            syscall_name(nr),
            nr,
            a[0],
            a[1],
            a[2],
            a[3],
            a[4],
            a[5],
            notif.pid
        );
        match nr {
            // -- Virtualized: I/O -------------------------------------------
            SYS_READ => self.sys_read(a[0], a[1], a[2]),
            SYS_WRITE => self.sys_write(a[0], a[1], a[2]),
            SYS_WRITEV => self.sys_writev(a[0], a[1], a[2]),
            SYS_CLOSE => self.sys_close(a[0]),
            SYS_LSEEK => self.sys_lseek(a[0], a[1], a[2]),
            SYS_FSTAT => self.sys_fstat(a[0], a[1]),
            SYS_NEWFSTATAT => self.sys_newfstatat(a[0], a[1], a[2], a[3]),

            // -- Virtualized: the file system (Stage 2) ----------------------
            SYS_OPENAT => self.sys_openat(a[0], a[1], a[2], a[3]),
            SYS_GETDENTS64 => self.sys_getdents64(a[0], a[1], a[2]),
            SYS_READLINK => self.sys_readlinkat(microvisor_abi::AT_FDCWD as u64, a[0], a[1], a[2]),
            SYS_READLINKAT => self.sys_readlinkat(a[0], a[1], a[2], a[3]),
            SYS_ACCESS => self.sys_faccessat(microvisor_abi::AT_FDCWD as u64, a[0], a[1]),
            SYS_FACCESSAT => self.sys_faccessat(a[0], a[1], a[2]),
            SYS_FACCESSAT2 => self.sys_faccessat(a[0], a[1], a[2]), // flags ignored (documented)
            SYS_MKDIRAT => self.sys_mkdirat(a[0], a[1], a[2]),
            SYS_UNLINKAT => self.sys_unlinkat(a[0], a[1], a[2]),

            // -- Virtualized: sockets (Stage 3, implemented in crate::sock) --
            SYS_SOCKET => self.sys_socket(a[0], a[1], a[2]),
            SYS_BIND => self.sys_bind(a[0], a[1], a[2]),
            SYS_LISTEN => self.sys_listen(a[0], a[1]),
            SYS_CONNECT => self.sys_connect(a[0], a[1], a[2]),
            SYS_ACCEPT => self.sys_accept(a[0], a[1], a[2]),
            SYS_SENDTO => self.sys_sendto(a[0], a[1], a[2], a[3], a[4], a[5]),
            SYS_RECVFROM => self.sys_recvfrom(a[0], a[1], a[2], a[3], a[4], a[5]),
            SYS_SENDMSG => self.sys_sendmsg(a[0], a[1], a[2]),
            SYS_RECVMSG => self.sys_recvmsg(a[0], a[1], a[2]),
            SYS_SHUTDOWN => self.sys_shutdown(a[0], a[1]),
            SYS_GETSOCKNAME => self.sys_getsockname(a[0], a[1], a[2], false),
            SYS_GETPEERNAME => self.sys_getsockname(a[0], a[1], a[2], true),
            SYS_SETSOCKOPT => self.sys_setsockopt(a[0], a[1], a[2], a[3], a[4]),
            SYS_GETSOCKOPT => self.sys_getsockopt(a[0], a[1], a[2], a[3], a[4]),
            SYS_POLL => self.sys_poll(a[0], a[1], a[2] as i32),
            SYS_PPOLL => self.sys_ppoll(a[0], a[1], a[2], a[3]),

            // -- Virtualized: memory (Stage 1) -------------------------------
            SYS_BRK => self.sys_brk(a[0]),
            SYS_MMAP => self.sys_mmap(a[0], a[1], a[2], a[3], a[4]),
            SYS_MUNMAP => self.sys_munmap(a[0], a[1]),
            SYS_MPROTECT => self.sys_mprotect(a[0], a[1], a[2]),

            // -- CONTINUE: must execute in the sandboxed thread --------------
            SYS_EXIT
            | SYS_EXIT_GROUP
            | SYS_ARCH_PRCTL
            | SYS_SET_TID_ADDRESS
            | SYS_SET_ROBUST_LIST
            | SYS_RSEQ => Response::Continue,

            // -- CONTINUE: transparent pass-through for now ------------------
            SYS_GETPID
            | SYS_GETTID
            | SYS_GETPPID
            | SYS_GETUID
            | SYS_GETEUID
            | SYS_GETGID
            | SYS_GETEGID
            | SYS_UNAME
            | SYS_GETRANDOM
            | SYS_CLOCK_GETTIME
            | SYS_PRLIMIT64 => Response::Continue,

            // -- Everything else: refuse loudly ------------------------------
            other => {
                trace!("UNHANDLED syscall nr={other} -> ENOSYS");
                Response::ReturnErrno(errno::ENOSYS)
            }
        }
    }

    // -----------------------------------------------------------------------
    // fd helpers
    // -----------------------------------------------------------------------

    /// Read a path argument out of the child and resolve it against `dirfd`.
    /// Returns the root-relative path or an errno.
    fn resolve_path(&self, dirfd: u64, path_ptr: u64) -> Result<String, i32> {
        let path = child_mem::read_cstr(self.child_pid, path_ptr, 4096).map_err(|e| errno_of(&e))?;
        // The dirfd is a C int: decode at 32-bit width (see sys_mmap's note).
        let dirfd = dirfd as u32 as i32;
        self.fs.lock().unwrap().resolve_at(dirfd, &path)
    }

    // -----------------------------------------------------------------------
    // I/O handlers
    // -----------------------------------------------------------------------

    /// `read(fd, buf, count)` — `man 2 read`.
    ///
    /// Stdio fds read from the supervisor's identically-numbered fd (the
    /// Stage 1 identity rule); Gofer files do a positioned `Tread` and
    /// advance the virtual offset.
    fn sys_read(&self, fd: u64, buf: u64, count: u64) -> Response {
        let fd = fd as u32 as i32;
        let mut fs = self.fs.lock().unwrap();
        match fs.get_mut(fd) {
            Some(FdEntry::Stdio { host_fd }) => {
                let host_fd = *host_fd;
                drop(fs);
                let mut data = vec![0u8; count.min(16 * 1024 * 1024) as usize];
                // SAFETY: `data` is valid for its length.
                let n = unsafe { libc::read(host_fd, data.as_mut_ptr().cast(), data.len()) };
                if n < 0 {
                    return Response::ReturnErrno(errno_of(&io::Error::last_os_error()));
                }
                data.truncate(n as usize);
                match child_mem::write(self.child_pid, buf, &data) {
                    Ok(()) => Response::ReturnValue(n as i64),
                    Err(e) => Response::ReturnErrno(errno_of(&e)),
                }
            }
            Some(FdEntry::File { fid, offset, .. }) => {
                let (fid, offset) = (*fid, *offset);
                let data = match self.gofer.lock().unwrap().read(fid, offset, count as u32) {
                    Ok(d) => d,
                    Err(e) => return Response::ReturnErrno(errno_of(&e)),
                };
                if let Some(FdEntry::File { offset, .. }) = fs.get_mut(fd) {
                    *offset += data.len() as u64;
                }
                match child_mem::write(self.child_pid, buf, &data) {
                    Ok(()) => Response::ReturnValue(data.len() as i64),
                    Err(e) => Response::ReturnErrno(errno_of(&e)),
                }
            }
            Some(FdEntry::Dir { .. }) => Response::ReturnErrno(errno::EISDIR),
            Some(FdEntry::Socket(_)) => {
                // read(2) on a socket is recv(2) without flags or address.
                drop(fs);
                self.sys_recvfrom(fd as u64, buf, count, 0, 0, 0)
            }
            _ => Response::ReturnErrno(errno::EBADF),
        }
    }

    /// `write(fd, buf, count)` — `man 2 write`.
    fn sys_write(&self, fd: u64, buf: u64, count: u64) -> Response {
        let fd = fd as u32 as i32;
        let data = match child_mem::read(self.child_pid, buf, count) {
            Ok(d) => d,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        let mut fs = self.fs.lock().unwrap();
        match fs.get_mut(fd) {
            Some(FdEntry::Stdio { host_fd }) => {
                let host_fd = *host_fd;
                drop(fs);
                // SAFETY: `data` is valid for its length; the supervisor
                // performs the I/O on the sandbox's behalf.
                let n = unsafe { libc::write(host_fd, data.as_ptr().cast(), data.len()) };
                if n < 0 {
                    return Response::ReturnErrno(errno_of(&io::Error::last_os_error()));
                }
                trace!("write(fd={fd}) -> {n}");
                Response::ReturnValue(n as i64)
            }
            Some(FdEntry::File { fid, offset, .. }) => {
                let (fid, off) = (*fid, *offset);
                match self.gofer.lock().unwrap().write(fid, off, &data) {
                    Ok(n) => {
                        if let Some(FdEntry::File { offset, .. }) = fs.get_mut(fd) {
                            *offset += n as u64;
                        }
                        Response::ReturnValue(n as i64)
                    }
                    Err(e) => Response::ReturnErrno(errno_of(&e)),
                }
            }
            Some(FdEntry::Socket(_)) => {
                // write(2) on a socket is send(2) without flags or address.
                drop(fs);
                drop(data); // re-read inside the sendto path
                self.sys_sendto(fd as u64, buf, count, 0, 0, 0)
            }
            _ => Response::ReturnErrno(errno::EBADF),
        }
    }

    /// `writev(fd, iovec, iovcnt)` — `man 2 writev`. Gathers the child's
    /// buffers, then behaves like `write` (stdio identity or Gofer `Twrite`).
    fn sys_writev(&self, fd: u64, iov_ptr: u64, iovcnt: u64) -> Response {
        if iovcnt == 0 || iovcnt > 1024 {
            return Response::ReturnErrno(errno::EINVAL);
        }
        // Each struct iovec is { void *iov_base; size_t iov_len; } = 16 bytes.
        let raw = match child_mem::read(self.child_pid, iov_ptr, iovcnt * 16) {
            Ok(d) => d,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        let mut gathered = Vec::new();
        for i in 0..iovcnt as usize {
            let base = u64::from_le_bytes(raw[i * 16..i * 16 + 8].try_into().unwrap());
            let len = u64::from_le_bytes(raw[i * 16 + 8..i * 16 + 16].try_into().unwrap());
            match child_mem::read(self.child_pid, base, len) {
                Ok(d) => gathered.extend_from_slice(&d),
                Err(e) => return Response::ReturnErrno(errno_of(&e)),
            }
        }
        // Reuse the write path on the gathered bytes.
        let fd32 = fd as u32 as i32;
        let mut fs = self.fs.lock().unwrap();
        match fs.get_mut(fd32) {
            Some(FdEntry::Stdio { host_fd }) => {
                let host_fd = *host_fd;
                drop(fs);
                // SAFETY: gathered is valid for its length.
                let n = unsafe { libc::write(host_fd, gathered.as_ptr().cast(), gathered.len()) };
                if n < 0 {
                    return Response::ReturnErrno(errno_of(&io::Error::last_os_error()));
                }
                trace!("writev(fd={fd32}) -> {n}");
                Response::ReturnValue(n as i64)
            }
            Some(FdEntry::File { fid, offset, .. }) => {
                let (fid, off) = (*fid, *offset);
                match self.gofer.lock().unwrap().write(fid, off, &gathered) {
                    Ok(n) => {
                        if let Some(FdEntry::File { offset, .. }) = fs.get_mut(fd32) {
                            *offset += n as u64;
                        }
                        Response::ReturnValue(n as i64)
                    }
                    Err(e) => Response::ReturnErrno(errno_of(&e)),
                }
            }
            _ => Response::ReturnErrno(errno::EBADF),
        }
    }

    /// `close(fd)` — `man 2 close`.
    ///
    /// Three cases: Gofer-backed fds clunk their fid; stdio entries just
    /// leave the virtual table (the real fd stays, unused); the child's real
    /// pre-jump fds (`RealFd`) get CONTINUE so the close *really* happens in
    /// the child — that is how the notification fd and handoff socket are
    /// torn down without keeping `close` in the filter allow-list.
    fn sys_close(&self, fd: u64) -> Response {
        let fd = fd as u32 as i32;
        let mut fs = self.fs.lock().unwrap();
        match fs.remove(fd) {
            Some(FdEntry::File { fid, .. }) | Some(FdEntry::Dir { fid, .. }) => {
                // Clunk errors don't change close(2)'s result for a valid fd.
                let _ = self.gofer.lock().unwrap().clunk(fid);
                Response::ReturnValue(0)
            }
            Some(FdEntry::Stdio { .. }) => Response::ReturnValue(0),
            Some(FdEntry::Socket(entry)) => {
                // Tear down the smoltcp socket: FIN for connected TCP, then
                // drop it from the socket set.
                drop(fs);
                self.sock_destroy(entry);
                Response::ReturnValue(0)
            }
            Some(FdEntry::RealFd { .. }) => Response::Continue,
            None => Response::ReturnErrno(errno::EBADF),
        }
    }

    /// `lseek(fd, offset, whence)` — `man 2 lseek`.
    ///
    /// Pure fd-table bookkeeping: 9P reads are positioned, so no Gofer
    /// round-trip is needed except for `SEEK_END` (file size via `Tgetattr`).
    fn sys_lseek(&self, fd: u64, offset: u64, whence: u64) -> Response {
        let fd = fd as u32 as i32;
        let offset = offset as i64;
        let mut fs = self.fs.lock().unwrap();
        match fs.get_mut(fd) {
            Some(FdEntry::File { fid, offset: cur, .. }) => {
                let base = match whence as i32 {
                    libc::SEEK_SET => 0i64,
                    libc::SEEK_CUR => *cur as i64,
                    libc::SEEK_END => {
                        let stat = match self.gofer.lock().unwrap().getattr_fid(*fid) {
                            Ok(s) => s,
                            Err(e) => return Response::ReturnErrno(errno_of(&e)),
                        };
                        // st_size lives at byte 48 of x86_64 struct stat.
                        i64::from_le_bytes(stat[48..56].try_into().unwrap())
                    }
                    _ => return Response::ReturnErrno(errno::EINVAL),
                };
                let new = base.saturating_add(offset);
                if new < 0 {
                    return Response::ReturnErrno(errno::EINVAL);
                }
                *cur = new as u64;
                Response::ReturnValue(new)
            }
            Some(FdEntry::Dir { offset: cur, .. }) => {
                // lseek(dir, 0, SEEK_SET) is rewinddir(3).
                if offset == 0 && whence as i32 == libc::SEEK_SET {
                    *cur = 0;
                    Response::ReturnValue(0)
                } else {
                    Response::ReturnErrno(errno::ESPIPE)
                }
            }
            Some(FdEntry::Stdio { .. }) => Response::ReturnErrno(errno::ESPIPE),
            _ => Response::ReturnErrno(errno::EBADF),
        }
    }

    /// `fstat(fd, struct stat *)` — `man 2 fstat`.
    fn sys_fstat(&self, fd: u64, statbuf: u64) -> Response {
        let fd = fd as u32 as i32;
        let stat_bytes: Vec<u8> = {
            let fs = self.fs.lock().unwrap();
            match fs.get(fd) {
                Some(FdEntry::Stdio { host_fd }) => {
                    let host_fd = *host_fd;
                    drop(fs);
                    // SAFETY: zeroed stat is a valid out-buffer.
                    let mut st: libc::stat = unsafe { std::mem::zeroed() };
                    // SAFETY: fd is one of our own stdio fds.
                    if unsafe { libc::fstat(host_fd, &mut st) } != 0 {
                        return Response::ReturnErrno(errno_of(&io::Error::last_os_error()));
                    }
                    // SAFETY: reading the 144 bytes of a valid struct stat.
                    unsafe {
                        std::slice::from_raw_parts(
                            &st as *const libc::stat as *const u8,
                            size_of::<libc::stat>(),
                        )
                    }
                    .to_vec()
                }
                Some(FdEntry::File { fid, .. }) | Some(FdEntry::Dir { fid, .. }) => {
                    let fid = *fid;
                    drop(fs);
                    match self.gofer.lock().unwrap().getattr_fid(fid) {
                        Ok(s) => s,
                        Err(e) => return Response::ReturnErrno(errno_of(&e)),
                    }
                }
                Some(FdEntry::Socket(_)) => {
                    // Sockets have no Gofer stat; synthesize a minimal
                    // S_IFSOCK struct stat (glibc only checks the type).
                    drop(fs);
                    // SAFETY: zeroed stat is a valid value to fill fields of.
                    let mut st: libc::stat = unsafe { std::mem::zeroed() };
                    st.st_mode = libc::S_IFSOCK as libc::mode_t;
                    // SAFETY: reading the 144 bytes of a valid struct stat.
                    unsafe {
                        std::slice::from_raw_parts(
                            &st as *const libc::stat as *const u8,
                            size_of::<libc::stat>(),
                        )
                    }
                    .to_vec()
                }
                _ => return Response::ReturnErrno(errno::EBADF),
            }
        };
        match child_mem::write(self.child_pid, statbuf, &stat_bytes) {
            Ok(()) => Response::ReturnValue(0),
            Err(e) => Response::ReturnErrno(errno_of(&e)),
        }
    }

    /// `newfstatat(dirfd, path, statbuf, flags)` — `man 2 stat`.
    ///
    /// `AT_EMPTY_PATH` + empty path is `fstat`; otherwise the path resolves
    /// virtually and the Gofer stats it (`AT_SYMLINK_NOFOLLOW` honored).
    fn sys_newfstatat(&self, dirfd: u64, path: u64, statbuf: u64, flags: u64) -> Response {
        let flags = flags as u32;
        let path_str = match child_mem::read_cstr(self.child_pid, path, 4096) {
            Ok(s) => s,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        if flags & microvisor_abi::AT_EMPTY_PATH != 0 && path_str.is_empty() {
            return self.sys_fstat(dirfd, statbuf);
        }
        let dirfd = dirfd as u32 as i32;
        let resolved = match self.fs.lock().unwrap().resolve_at(dirfd, &path_str) {
            Ok(r) => r,
            Err(e) => return Response::ReturnErrno(e),
        };
        let nofollow = flags & microvisor_abi::AT_SYMLINK_NOFOLLOW != 0;
        let stat_bytes = match self.gofer.lock().unwrap().getattr_path(&resolved, nofollow) {
            Ok(s) => s,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        match child_mem::write(self.child_pid, statbuf, &stat_bytes) {
            Ok(()) => Response::ReturnValue(0),
            Err(e) => Response::ReturnErrno(errno_of(&e)),
        }
    }

    // -----------------------------------------------------------------------
    // File-system handlers (Stage 2)
    // -----------------------------------------------------------------------

    /// `openat(dirfd, path, flags, mode)` — `man 2 openat`.
    ///
    /// The Sentry resolves the virtual path, the Gofer opens it confined
    /// (`RESOLVE_IN_ROOT`), and the result is installed in the fd table as a
    /// `File` or `Dir` entry (per the returned qid's type).
    fn sys_openat(&self, dirfd: u64, path: u64, flags: u64, mode: u64) -> Response {
        let resolved = match self.resolve_path(dirfd, path) {
            Ok(r) => r,
            Err(e) => return Response::ReturnErrno(e),
        };
        let (fid, qid) = match self
            .gofer
            .lock()
            .unwrap()
            .lopen(&resolved, flags as u32, mode as u32)
        {
            Ok(fq) => fq,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        let entry = if qid.qtype == 0x80 {
            FdEntry::Dir {
                fid,
                path: resolved.clone(),
                offset: 0,
            }
        } else {
            FdEntry::File {
                fid,
                path: resolved.clone(),
                offset: 0,
            }
        };
        let fd = self.fs.lock().unwrap().install(entry);
        trace!("openat({resolved:?}, flags={flags:#x}) -> fd {fd} (fid {fid})");
        Response::ReturnValue(i64::from(fd))
    }

    /// `getdents64(fd, dirp, count)` — `man 2 getdents64`.
    ///
    /// The Gofer returns raw host `linux_dirent64` records (already the
    /// child's ABI); the Sentry tracks the resume cookie (`d_off` of the
    /// last record) per fd and copies the batch into the child.
    fn sys_getdents64(&self, fd: u64, buf: u64, count: u64) -> Response {
        let fd = fd as u32 as i32;
        let mut fs = self.fs.lock().unwrap();
        let (fid, offset) = match fs.get(fd) {
            Some(FdEntry::Dir { fid, offset, .. }) => (*fid, *offset),
            Some(_) => return Response::ReturnErrno(errno::ENOTDIR),
            None => return Response::ReturnErrno(errno::EBADF),
        };
        let data = match self
            .gofer
            .lock()
            .unwrap()
            .readdir(fid, offset, count.min(65536) as u32)
        {
            Ok(d) => d,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        if data.is_empty() {
            return Response::ReturnValue(0); // end of directory
        }
        // Walk the records to find the last d_off (resume cookie). Record
        // layout: d_ino u64 @0, d_off i64 @8, d_reclen u16 @16, d_type u8 @18.
        let mut pos = 0usize;
        let mut last_off = offset as i64;
        while pos + 19 <= data.len() {
            let reclen = u16::from_le_bytes([data[pos + 16], data[pos + 17]]) as usize;
            if reclen < 19 || pos + reclen > data.len() {
                break; // malformed tail; stop walking
            }
            last_off = i64::from_le_bytes(data[pos + 8..pos + 16].try_into().unwrap());
            pos += reclen;
        }
        if let Some(FdEntry::Dir { offset, .. }) = fs.get_mut(fd) {
            *offset = last_off as u64;
        }
        match child_mem::write(self.child_pid, buf, &data) {
            Ok(()) => Response::ReturnValue(data.len() as i64),
            Err(e) => Response::ReturnErrno(errno_of(&e)),
        }
    }

    /// `readlinkat(dirfd, path, buf, bufsiz)` — `man 2 readlinkat`.
    fn sys_readlinkat(&self, dirfd: u64, path: u64, buf: u64, bufsiz: u64) -> Response {
        let resolved = match self.resolve_path(dirfd, path) {
            Ok(r) => r,
            Err(e) => return Response::ReturnErrno(e),
        };
        let target = match self.gofer.lock().unwrap().readlink(&resolved) {
            Ok(t) => t,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        // readlink does NOT NUL-terminate; it truncates to bufsiz.
        let bytes = target.as_bytes();
        let n = bytes.len().min(bufsiz as usize);
        match child_mem::write(self.child_pid, buf, &bytes[..n]) {
            Ok(()) => Response::ReturnValue(n as i64),
            Err(e) => Response::ReturnErrno(errno_of(&e)),
        }
    }

    /// `faccessat(dirfd, path, mode)` — `man 2 faccessat`.
    fn sys_faccessat(&self, dirfd: u64, path: u64, mode: u64) -> Response {
        let resolved = match self.resolve_path(dirfd, path) {
            Ok(r) => r,
            Err(e) => return Response::ReturnErrno(e),
        };
        match self.gofer.lock().unwrap().access(&resolved, mode as u32) {
            Ok(()) => Response::ReturnValue(0),
            Err(e) => Response::ReturnErrno(errno_of(&e)),
        }
    }

    /// `mkdirat(dirfd, path, mode)` — `man 2 mkdirat`.
    fn sys_mkdirat(&self, dirfd: u64, path: u64, mode: u64) -> Response {
        let resolved = match self.resolve_path(dirfd, path) {
            Ok(r) => r,
            Err(e) => return Response::ReturnErrno(e),
        };
        match self.gofer.lock().unwrap().mkdir(&resolved, mode as u32) {
            Ok(()) => Response::ReturnValue(0),
            Err(e) => Response::ReturnErrno(errno_of(&e)),
        }
    }

    /// `unlinkat(dirfd, path, flags)` — `man 2 unlinkat` (also `rmdir` via
    /// `AT_REMOVEDIR`).
    fn sys_unlinkat(&self, dirfd: u64, path: u64, flags: u64) -> Response {
        let resolved = match self.resolve_path(dirfd, path) {
            Ok(r) => r,
            Err(e) => return Response::ReturnErrno(e),
        };
        match self
            .gofer
            .lock()
            .unwrap()
            .unlinkat(&resolved, flags as u32)
        {
            Ok(()) => Response::ReturnValue(0),
            Err(e) => Response::ReturnErrno(errno_of(&e)),
        }
    }

    // -----------------------------------------------------------------------
    // Memory handlers (Stage 1, unchanged)
    // -----------------------------------------------------------------------

    /// `brk(addr)` — `man 2 brk`. Fully virtualized by the tracker: the
    /// kernel contract is "return the new break, or the current break on
    /// failure — never an errno". Memory is usable because the brk arena was
    /// pre-mapped by the loader.
    fn sys_brk(&self, addr: u64) -> Response {
        let mut mem = self.mem.lock().unwrap();
        let new = mem.brk.brk(addr);
        trace!("brk({addr:#x}) -> {new:#x}");
        Response::ReturnValue(new as i64)
    }

    /// `mmap(addr, len, prot, flags, fd, offset)` — `man 2 mmap`.
    ///
    /// Stage 2 supports anonymous private mappings from the arena. File
    /// mappings arrive with a later stage (`ENODEV` for now); `PROT_EXEC` is
    /// denied (W^X policy); `MAP_FIXED` works only inside the arena.
    fn sys_mmap(&self, addr: u64, len: u64, prot: u64, flags: u64, fd: u64) -> Response {
        let prot = prot as u32;
        let flags = flags as u32;
        // The fd argument is a C `int`: only the low 32 bits are meaningful
        // (glibc passes -1 zero-extended from some call sites).
        let fd = fd as u32 as i32;
        if len == 0 {
            return Response::ReturnErrno(errno::EINVAL);
        }
        if flags & microvisor_abi::MAP_ANONYMOUS == 0 || fd != -1 {
            trace!("mmap: file mapping not supported yet (fd={fd}) -> ENODEV");
            return Response::ReturnErrno(errno::ENODEV);
        }
        if prot & microvisor_abi::PROT_EXEC != 0 {
            trace!("mmap: PROT_EXEC denied by the arena W^X policy -> EPERM");
            return Response::ReturnErrno(errno::EPERM);
        }
        let mut mem = self.mem.lock().unwrap();
        if flags & microvisor_abi::MAP_FIXED != 0 {
            let range = Range { start: addr, len };
            if mem.mmap_arena.alloc_at(range) {
                trace!("mmap MAP_FIXED({addr:#x}, {len:#x}) -> {addr:#x}");
                return Response::ReturnValue(addr as i64);
            }
            trace!("mmap MAP_FIXED({addr:#x}, {len:#x}) outside arena -> ENOMEM");
            return Response::ReturnErrno(errno::ENOMEM);
        }
        match mem.mmap_arena.alloc(len) {
            Some(base) => {
                trace!("mmap(len={len:#x}, prot={prot:#x}) -> {base:#x}");
                Response::ReturnValue(base as i64)
            }
            None => {
                trace!("mmap(len={len:#x}): arena exhausted -> ENOMEM");
                Response::ReturnErrno(errno::ENOMEM)
            }
        }
    }

    /// `munmap(addr, len)` — `man 2 munmap`. Arena ranges are virtual frees;
    /// non-arena ranges CONTINUE; partial overlaps are malformed.
    fn sys_munmap(&self, addr: u64, len: u64) -> Response {
        if len == 0 || addr != microvisor_abi::page_floor(addr) {
            return Response::ReturnErrno(errno::EINVAL);
        }
        let range = Range { start: addr, len };
        let mut mem = self.mem.lock().unwrap();
        if mem.mmap_arena.contains(&range) {
            if mem.mmap_arena.is_allocated(&range) {
                mem.mmap_arena.free(range);
            }
            trace!("munmap({addr:#x}, {len:#x}) -> virtual free");
            return Response::ReturnValue(0);
        }
        let brk_arena = mem.brk.arena();
        if brk_arena.overlaps(&range) || mem.mmap_arena.bounds().overlaps(&range) {
            trace!("munmap({addr:#x}, {len:#x}) partially overlaps an arena -> EINVAL");
            return Response::ReturnErrno(errno::EINVAL);
        }
        drop(mem);
        Response::Continue
    }

    /// `mprotect(addr, len, prot)` — `man 2 mprotect`. CONTINUE, but adding
    /// `PROT_EXEC` to arena pages is denied (the W^X policy from `sys_mmap`).
    fn sys_mprotect(&self, addr: u64, len: u64, prot: u64) -> Response {
        let range = Range { start: addr, len };
        let mem = self.mem.lock().unwrap();
        let in_arena = mem.mmap_arena.contains(&range) || mem.brk.arena().contains(&range);
        drop(mem);
        if in_arena && prot as u32 & microvisor_abi::PROT_EXEC != 0 {
            trace!("mprotect({addr:#x}, {len:#x}, +EXEC) in arena denied -> EPERM");
            return Response::ReturnErrno(errno::EPERM);
        }
        Response::Continue
    }
}

/// Extract a positive errno from an io::Error, defaulting to EINVAL.
fn errno_of(e: &io::Error) -> i32 {
    e.raw_os_error().unwrap_or(errno::EINVAL)
}

/// Human-readable name for trace lines; unknown numbers print as `sys_N`.
fn syscall_name(nr: i32) -> String {
    let name = match nr {
        SYS_READ => "read",
        SYS_WRITE => "write",
        SYS_CLOSE => "close",
        SYS_LSEEK => "lseek",
        SYS_FSTAT => "fstat",
        SYS_MMAP => "mmap",
        SYS_MPROTECT => "mprotect",
        SYS_MUNMAP => "munmap",
        SYS_BRK => "brk",
        SYS_IOCTL => "ioctl",
        SYS_WRITEV => "writev",
        SYS_ACCESS => "access",
        SYS_GETPID => "getpid",
        SYS_SOCKET => "socket",
        SYS_CONNECT => "connect",
        SYS_ACCEPT => "accept",
        SYS_SENDTO => "sendto",
        SYS_RECVFROM => "recvfrom",
        SYS_SENDMSG => "sendmsg",
        SYS_RECVMSG => "recvmsg",
        SYS_SHUTDOWN => "shutdown",
        SYS_BIND => "bind",
        SYS_LISTEN => "listen",
        SYS_GETSOCKNAME => "getsockname",
        SYS_GETPEERNAME => "getpeername",
        SYS_SETSOCKOPT => "setsockopt",
        SYS_GETSOCKOPT => "getsockopt",
        SYS_POLL => "poll",
        SYS_PPOLL => "ppoll",
        SYS_EXIT => "exit",
        SYS_UNAME => "uname",
        SYS_READLINK => "readlink",
        SYS_GETUID => "getuid",
        SYS_GETGID => "getgid",
        SYS_GETEUID => "geteuid",
        SYS_GETEGID => "getegid",
        SYS_GETPPID => "getppid",
        SYS_ARCH_PRCTL => "arch_prctl",
        SYS_GETTID => "gettid",
        SYS_GETDENTS64 => "getdents64",
        SYS_EXIT_GROUP => "exit_group",
        SYS_OPENAT => "openat",
        SYS_MKDIRAT => "mkdirat",
        SYS_NEWFSTATAT => "newfstatat",
        SYS_UNLINKAT => "unlinkat",
        SYS_READLINKAT => "readlinkat",
        SYS_FACCESSAT => "faccessat",
        SYS_SET_TID_ADDRESS => "set_tid_address",
        SYS_SET_ROBUST_LIST => "set_robust_list",
        SYS_RSEQ => "rseq",
        SYS_GETRANDOM => "getrandom",
        SYS_CLOCK_GETTIME => "clock_gettime",
        SYS_PRLIMIT64 => "prlimit64",
        SYS_FACCESSAT2 => "faccessat2",
        _ => return format!("sys_{nr}"),
    };
    name.to_string()
}
