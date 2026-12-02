//! The syscall dispatch table and the core handlers, re-plumbed for
//! multi-process sandboxes in Stage 4.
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
//!    syscalls against the toy allocator, the file family against the
//!    virtual fd table + Gofer, and (Stage 4) processes/signals/pollables
//!    against the task model. The host kernel never sees the call.
//! 2. **CONTINUE** — thread-local effects (`arch_prctl`, `exit_group`),
//!    address-space effects the supervisor cannot perform remotely
//!    (Stage 4's real `clone`/`execve`-mappings), and pure-passthrough
//!    queries (`wait4`, ids) execute for real in the child.
//! 3. **Refuse** — everything else gets `ENOSYS`, loudly and traceably.
//!
//! ## Locking discipline
//!
//! The per-process mutexes are `mem` (toy allocator), `files` (fd table +
//! cwd), `signals` (sigtables); the kernel-wide ones are `gofer` (9P client)
//! and `net` (netstack). Handlers that need both `files` and `gofer` always
//! take them in that order (`files` → `gofer`), never the reverse, so the
//! pool cannot deadlock. With multi-process sandboxes several syscalls are
//! genuinely outstanding at once — the discipline is load-bearing now.

use std::io;
use std::sync::Mutex;

use microvisor_abi::errno;
use microvisor_abi::poll::O_CLOEXEC;
use microvisor_abi::syscall::*;
use microvisor_netstack::NetStack;

use crate::child_mem;
use crate::exec;
use crate::fs::FdEntry;
use crate::p9client::P9Client;
use crate::pollables;
use crate::process;
use crate::procfs;
use crate::seccomp::{Notification, Response};
use crate::signal;
use crate::task::{Task, TaskTable};
use crate::trace;

/// The Stage 4 kernel: everything needed to answer one notification for any
/// task of the sandbox.
///
/// Per-task/per-process state lives in [`TaskTable`] (see `crate::task`);
/// this struct holds only what is shared across the whole sandbox: the
/// Gofer connection (all host file I/O), the netstack, and the task registry.
pub struct Kernel {
    /// All live tasks (keyed by real tid) plus fork snapshots.
    pub(crate) tasks: Mutex<TaskTable>,
    /// The Gofer connection (all host file I/O goes through it).
    pub(crate) gofer: std::sync::Arc<Mutex<P9Client>>,
    /// The network stack, if the sandbox was started with `--net`.
    pub(crate) net: Mutex<Option<NetStack>>,
}

impl Kernel {
    /// Build the kernel state around the init task, a connected Gofer
    /// client, and an optional netstack.
    pub fn new(init: std::sync::Arc<Task>, gofer: P9Client, net: Option<NetStack>) -> Self {
        let mut tasks = TaskTable::default();
        tasks.register_init(init);
        Self {
            tasks: Mutex::new(tasks),
            gofer: std::sync::Arc::new(Mutex::new(gofer)),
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
        let tid = notif.pid as i32;
        let t = self.tasks.lock().unwrap().get_or_instantiate(tid);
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
            tid
        );

        // Exec-in-flight: while the in-process trampoline maps the new image,
        // its mmap-family calls must REALLY execute (CONTINUE), not receive
        // arena addresses. The staged plan decrements the counter to zero
        // exactly when the trampoline is done (see crate::exec).
        if t.proc_.exec_steps.load(std::sync::atomic::Ordering::Relaxed) > 0
            && matches!(nr, SYS_MMAP | SYS_MPROTECT | SYS_MUNMAP)
        {
            let left = t
                .proc_
                .exec_steps
                .fetch_sub(1, std::sync::atomic::Ordering::Relaxed)
                - 1;
            trace!("exec trampoline syscall {} -> CONTINUE ({left} left)", syscall_name(nr));
            return Response::Continue;
        }

        // A pending signal must not replace the real frame restore or exit.
        if nr == SYS_RT_SIGRETURN {
            return Response::Continue;
        }
        let response = match nr {
            // -- Virtualized: I/O -------------------------------------------
            SYS_READ => self.sys_read(&t, a[0], a[1], a[2]),
            SYS_WRITE => self.sys_write(&t, a[0], a[1], a[2]),
            SYS_WRITEV => self.sys_writev(&t, a[0], a[1], a[2]),
            SYS_CLOSE => self.sys_close(&t, a[0]),
            SYS_LSEEK => self.sys_lseek(&t, a[0], a[1], a[2]),
            SYS_FSTAT => self.sys_fstat(&t, a[0], a[1]),
            SYS_NEWFSTATAT => self.sys_newfstatat(&t, a[0], a[1], a[2], a[3]),

            // -- Virtualized: the file system (Stage 2) ----------------------
            SYS_OPENAT => self.sys_openat(&t, a[0], a[1], a[2], a[3]),
            SYS_GETDENTS64 => self.sys_getdents64(&t, a[0], a[1], a[2]),
            SYS_READLINK => self.sys_readlinkat(&t, microvisor_abi::AT_FDCWD as u64, a[0], a[1], a[2]),
            SYS_READLINKAT => self.sys_readlinkat(&t, a[0], a[1], a[2], a[3]),
            SYS_ACCESS => self.sys_faccessat(&t, microvisor_abi::AT_FDCWD as u64, a[0], a[1]),
            SYS_FACCESSAT => self.sys_faccessat(&t, a[0], a[1], a[2]),
            SYS_FACCESSAT2 => self.sys_faccessat(&t, a[0], a[1], a[2]), // flags ignored (documented)
            SYS_MKDIRAT => self.sys_mkdirat(&t, a[0], a[1], a[2]),
            SYS_UNLINKAT => self.sys_unlinkat(&t, a[0], a[1], a[2]),

            // -- Virtualized: sockets (Stage 3, implemented in crate::sock) --
            SYS_SOCKET => self.sys_socket(&t, a[0], a[1], a[2]),
            SYS_BIND => self.sys_bind(&t, a[0], a[1], a[2]),
            SYS_LISTEN => self.sys_listen(&t, a[0], a[1]),
            SYS_CONNECT => self.sys_connect(&t, a[0], a[1], a[2]),
            SYS_ACCEPT => self.sys_accept(&t, a[0], a[1], a[2], 0),
            SYS_ACCEPT4 => self.sys_accept(&t, a[0], a[1], a[2], a[3] as i32),
            SYS_SENDTO => self.sys_sendto(&t, a[0], a[1], a[2], a[3], a[4], a[5]),
            SYS_RECVFROM => self.sys_recvfrom(&t, a[0], a[1], a[2], a[3], a[4], a[5]),
            SYS_SENDMSG => self.sys_sendmsg(&t, a[0], a[1], a[2]),
            SYS_RECVMSG => self.sys_recvmsg(&t, a[0], a[1], a[2]),
            SYS_SHUTDOWN => self.sys_shutdown(&t, a[0], a[1]),
            SYS_GETSOCKNAME => self.sys_getsockname(&t, a[0], a[1], a[2], false),
            SYS_GETPEERNAME => self.sys_getsockname(&t, a[0], a[1], a[2], true),
            SYS_SETSOCKOPT => self.sys_setsockopt(&t, a[0], a[1], a[2], a[3], a[4]),
            SYS_GETSOCKOPT => self.sys_getsockopt(&t, a[0], a[1], a[2], a[3], a[4]),
            SYS_POLL => self.sys_poll(&t, a[0], a[1], a[2] as i32),
            SYS_PPOLL => self.sys_ppoll(&t, a[0], a[1], a[2], a[3]),

            // -- Virtualized: memory (Stage 1) -------------------------------
            SYS_BRK => self.sys_brk(&t, a[0]),
            SYS_MMAP => self.sys_mmap(&t, a[0], a[1], a[2], a[3], a[4]),
            SYS_MUNMAP => self.sys_munmap(&t, a[0], a[1]),
            SYS_MPROTECT => self.sys_mprotect(&t, a[0], a[1], a[2]),

            // -- Virtualized: processes (Stage 4, crate::process) ------------
            SYS_CLONE => process::sys_clone(self, &t, a[0] as i32),
            // raw fork()/vfork() take no arguments: the kernel applies its
            // own semantics (SIGCHLD fork; VFORK|VM vfork) on CONTINUE.
            SYS_FORK => process::sys_clone(self, &t, 0),
            SYS_VFORK => process::sys_clone(self, &t, crate::task::CLONE_VFORK | crate::task::CLONE_VM),
            SYS_EXECVE => exec::sys_execve(self, &t, a[0], a[1], a[2]),
            SYS_KILL => signal::sys_kill(self, &t, a[0] as i32, a[1] as i32),
            SYS_TKILL => signal::sys_tkill(self, &t, a[0] as i32, a[1] as i32),
            SYS_TGKILL => signal::sys_tgkill(self, &t, a[0] as i32, a[1] as i32, a[2] as i32),

            // -- Virtualized: signals (Stage 4, crate::signal) ---------------
            SYS_RT_SIGACTION => signal::sys_rt_sigaction(self, &t, a[0], a[1], a[2], a[3]),
            SYS_RT_SIGPROCMASK => signal::sys_rt_sigprocmask(self, &t, a[0], a[1], a[2], a[3]),
            SYS_RT_SIGPENDING => signal::sys_rt_sigpending(self, &t, a[0], a[1]),
            SYS_SIGALTSTACK => signal::sys_sigaltstack(self, &t, a[0], a[1]),
            SYS_RT_SIGSUSPEND => signal::sys_rt_sigsuspend(self, &t, a[0], a[1]),

            // -- Virtualized: the pollable fd family (Stage 4, pollables) ----
            SYS_PIPE => pollables::sys_pipe(self, &t, a[0], 0),
            SYS_PIPE2 => pollables::sys_pipe(self, &t, a[0], a[1] as i32),
            SYS_DUP => pollables::sys_dup(self, &t, a[0], None, false),
            SYS_DUP2 => pollables::sys_dup(self, &t, a[0], Some(a[1]), false),
            SYS_DUP3 => {
                let flags = a[2] as u32;
                if flags & !O_CLOEXEC != 0 || a[0] as u32 == a[1] as u32 {
                    Response::ReturnErrno(errno::EINVAL)
                } else {
                    pollables::sys_dup(self, &t, a[0], Some(a[1]), flags & O_CLOEXEC != 0)
                }
            }
            SYS_FCNTL => pollables::sys_fcntl(self, &t, a[0], a[1] as i32, a[2]),
            SYS_EVENTFD2 => pollables::sys_eventfd2(self, &t, a[0], a[1] as i32),
            SYS_TIMERFD_CREATE => pollables::sys_timerfd_create(self, &t, a[0] as i32, a[1] as i32),
            SYS_TIMERFD_SETTIME => pollables::sys_timerfd_settime(self, &t, a[0], a[1] as i32, a[2], a[3]),
            SYS_TIMERFD_GETTIME => pollables::sys_timerfd_gettime(self, &t, a[0], a[1]),
            SYS_SIGNALFD4 => pollables::sys_signalfd4(&t, a[0], a[1], a[2], a[3] as i32),
            SYS_EPOLL_CREATE1 => pollables::sys_epoll_create1(self, &t, a[0] as i32),
            SYS_EPOLL_CTL => pollables::sys_epoll_ctl(self, &t, a[0], a[1] as i32, a[2], a[3]),
            SYS_EPOLL_WAIT | SYS_EPOLL_PWAIT => {
                pollables::sys_epoll_wait(self, &t, a[0], a[1], a[2], a[3] as i32)
            }

            // -- Virtualized: cwd and misc process state ---------------------
            SYS_CHDIR => pollables::sys_chdir(self, &t, a[0]),
            SYS_FCHDIR => pollables::sys_fchdir(self, &t, a[0]),
            SYS_GETCWD => pollables::sys_getcwd(self, &t, a[0], a[1]),
            SYS_UMASK => pollables::sys_umask(&t, a[0]),
            SYS_IOCTL => pollables::sys_ioctl(&t, a[0], a[1], a[2]),

            // -- CONTINUE: must execute in the sandboxed thread --------------
            SYS_ARCH_PRCTL
            | SYS_SET_TID_ADDRESS
            | SYS_SET_ROBUST_LIST
            | SYS_RSEQ => Response::Continue,

            // -- CONTINUE: process lifecycle the kernel must own -------------
            SYS_EXIT => {
                self.tasks.lock().unwrap().remove(tid);
                return Response::Continue;
            }
            SYS_EXIT_GROUP => {
                self.tasks.lock().unwrap().remove_tgid(t.real_tgid);
                return Response::Continue;
            }
            // wait4/waitid: the sandbox parent/child relations are REAL (fork
            // is a real kernel fork), so the kernel reaps correctly and the
            // exit status needs no translation. Pure CONTINUE.
            SYS_WAIT4 | SYS_WAITID => Response::Continue,
            // Process groups/sessions: real (CONTINUE). Namespaces pids are
            // not virtualized in this learning sandbox.
            SYS_GETPGID | SYS_SETPGID | SYS_SETSID | SYS_GETSID => Response::Continue,

            // -- Refuse: namespaces cannot be virtualized --------------------
            SYS_CLONE3 => {
                trace!("clone3 -> ENOSYS (glibc falls back to clone)");
                Response::ReturnErrno(errno::ENOSYS)
            }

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
            | SYS_PRLIMIT64
            | SYS_NANOSLEEP
            | SYS_CLOCK_NANOSLEEP
            | SYS_SCHED_YIELD
            | SYS_GETTIMEOFDAY
            | SYS_TIMES
            | SYS_GETRUSAGE => Response::Continue,

            // -- Everything else: refuse loudly ------------------------------
            other => {
                trace!("UNHANDLED syscall nr={other} -> ENOSYS");
                Response::ReturnErrno(errno::ENOSYS)
            }
        };

        // Stage 4 signal delivery: if the task has a deliverable pending
        // signal, the answer is wrapped — the staged frame plus the reserved
        // SIGUSR2 run on the return-to-userspace path instead (see signal.rs).
        signal::deliver_on_answer(&t, response)
    }

    // -----------------------------------------------------------------------
    // fd helpers
    // -----------------------------------------------------------------------

    /// Read a path argument out of the child and resolve it against `dirfd`.
    /// Returns the root-relative path or an errno.
    fn resolve_path(&self, t: &Task, dirfd: u64, path_ptr: u64) -> Result<String, i32> {
        let path = child_mem::read_cstr(t.mem_pid(), path_ptr, 4096).map_err(|e| errno_of(&e))?;
        // The dirfd is a C int: decode at 32-bit width (see sys_mmap's note).
        let dirfd = dirfd as u32 as i32;
        t.proc_.files.lock().unwrap().resolve_at(dirfd, &path)
    }

    /// [`Kernel::resolve_path`] with public visibility for the sibling
    /// handler modules (`crate::pollables`, `crate::process`, ...).
    pub(crate) fn resolve_path_pub(&self, t: &Task, dirfd: u64, path_ptr: u64) -> Result<String, i32> {
        self.resolve_path(t, dirfd, path_ptr)
    }

    // -----------------------------------------------------------------------
    // I/O handlers
    // -----------------------------------------------------------------------

    /// `read(fd, buf, count)` — `man 2 read`.
    ///
    /// Stdio fds read from the supervisor's identically-numbered fd (the
    /// Stage 1 identity rule); Gofer files do a positioned `Tread` and
    /// advance the virtual offset; Stage 4 pollables (pipes, eventfd,
    /// timerfd, signalfd, /proc files) are served by `crate::pollables`.
    fn sys_read(&self, t: &Task, fd: u64, buf: u64, count: u64) -> Response {
        let fd = fd as u32 as i32;
        let mut fs = t.proc_.files.lock().unwrap();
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
                match child_mem::write(t.mem_pid(), buf, &data) {
                    Ok(()) => Response::ReturnValue(n as i64),
                    Err(e) => Response::ReturnErrno(errno_of(&e)),
                }
            }
            Some(FdEntry::File { file }) => {
                let mut offset = file.offset.lock().unwrap();
                let data = match self.gofer.lock().unwrap().read(file.fid, *offset, count.min(u32::MAX as u64) as u32) {
                    Ok(d) => d,
                    Err(e) => return Response::ReturnErrno(errno_of(&e)),
                };
                *offset += data.len() as u64;
                match child_mem::write(t.mem_pid(), buf, &data) {
                    Ok(()) => Response::ReturnValue(data.len() as i64),
                    Err(e) => Response::ReturnErrno(errno_of(&e)),
                }
            }
            Some(FdEntry::Dir { .. }) => Response::ReturnErrno(errno::EISDIR),
            Some(FdEntry::Socket(_)) => {
                // read(2) on a socket is recv(2) without flags or address.
                drop(fs);
                self.sys_recvfrom(t, fd as u64, buf, count, 0, 0, 0)
            }
            // Stage 4 pollables.
            Some(FdEntry::PipeRead { .. })
            | Some(FdEntry::EventFd(_))
            | Some(FdEntry::TimerFd(_))
            | Some(FdEntry::SignalFd(_))
            | Some(FdEntry::MemFile(_)) => {
                drop(fs);
                pollables::read_fd(self, t, fd, buf, count)
            }
            _ => Response::ReturnErrno(errno::EBADF),
        }
    }

    /// `write(fd, buf, count)` — `man 2 write`.
    fn sys_write(&self, t: &Task, fd: u64, buf: u64, count: u64) -> Response {
        let fd = fd as u32 as i32;
        let data = match child_mem::read(t.mem_pid(), buf, count) {
            Ok(d) => d,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        let mut fs = t.proc_.files.lock().unwrap();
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
            Some(FdEntry::File { file }) => {
                let mut offset = file.offset.lock().unwrap();
                match self.gofer.lock().unwrap().write(file.fid, *offset, &data) {
                    Ok(n) => {
                        *offset += n as u64;
                        Response::ReturnValue(n as i64)
                    }
                    Err(e) => Response::ReturnErrno(errno_of(&e)),
                }
            }
            Some(FdEntry::Socket(_)) => {
                // write(2) on a socket is send(2) without flags or address.
                drop(fs);
                drop(data); // re-read inside the sendto path
                self.sys_sendto(t, fd as u64, buf, count, 0, 0, 0)
            }
            Some(FdEntry::PipeWrite { .. }) | Some(FdEntry::EventFd(_)) => {
                drop(fs);
                pollables::write_fd(self, t, fd, &data)
            }
            _ => Response::ReturnErrno(errno::EBADF),
        }
    }

    /// `writev(fd, iovec, iovcnt)` — `man 2 writev`. Gathers the child's
    /// buffers, then behaves like `write` (stdio identity or Gofer `Twrite`).
    fn sys_writev(&self, t: &Task, fd: u64, iov_ptr: u64, iovcnt: u64) -> Response {
        if iovcnt == 0 || iovcnt > 1024 {
            return Response::ReturnErrno(errno::EINVAL);
        }
        // Each struct iovec is { void *iov_base; size_t iov_len; } = 16 bytes.
        let raw = match child_mem::read(t.mem_pid(), iov_ptr, iovcnt * 16) {
            Ok(d) => d,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        let mut gathered = Vec::new();
        for i in 0..iovcnt as usize {
            let base = u64::from_le_bytes(raw[i * 16..i * 16 + 8].try_into().unwrap());
            let len = u64::from_le_bytes(raw[i * 16 + 8..i * 16 + 16].try_into().unwrap());
            match child_mem::read(t.mem_pid(), base, len) {
                Ok(d) => gathered.extend_from_slice(&d),
                Err(e) => return Response::ReturnErrno(errno_of(&e)),
            }
        }
        // Reuse the write path on the gathered bytes.
        let fd32 = fd as u32 as i32;
        let mut fs = t.proc_.files.lock().unwrap();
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
            Some(FdEntry::File { file }) => {
                let mut offset = file.offset.lock().unwrap();
                match self.gofer.lock().unwrap().write(file.fid, *offset, &gathered) {
                    Ok(n) => {
                        *offset += n as u64;
                        Response::ReturnValue(n as i64)
                    }
                    Err(e) => Response::ReturnErrno(errno_of(&e)),
                }
            }
            Some(FdEntry::PipeWrite { .. }) | Some(FdEntry::EventFd(_)) => {
                drop(fs);
                pollables::write_fd(self, t, fd32, &gathered)
            }
            _ => Response::ReturnErrno(errno::EBADF),
        }
    }

    /// `close(fd)` — `man 2 close`.
    ///
    /// Gofer-backed fds release their description; pollables leave the table
    /// (their `Arc` state dies with the last reference); the child's real
    /// pre-jump fds (`RealFd`) get CONTINUE so the close *really* happens in
    /// the child. Pipe ends mark the shared queue closed so the peer sees
    /// EOF/EPIPE.
    fn sys_close(&self, t: &Task, fd: u64) -> Response {
        let fd = fd as u32 as i32;
        let mut fs = t.proc_.files.lock().unwrap();
        // Deregister from epoll sets first (see FdTable::remove_from_epoll_sets):
        // closing a fd must not leave it registered in any epoll instance.
        fs.remove_from_epoll_sets(fd);
        match fs.remove_slot(fd) {
            Some(slot) => match slot.entry {
                FdEntry::Stdio { .. } => Response::ReturnValue(0),
                FdEntry::Socket(entry) => {
                    // Tear down the smoltcp socket: FIN for connected TCP, then
                    // drop it from the socket set.
                    drop(fs);
                    self.sock_destroy(entry);
                    Response::ReturnValue(0)
                }
                FdEntry::RealFd { .. } => Response::Continue,
                // Pipe endpoints and Gofer descriptions close on last drop.
                _ => Response::ReturnValue(0),
            },
            None => Response::ReturnErrno(errno::EBADF),
        }
    }

    /// `lseek(fd, offset, whence)` — `man 2 lseek`.
    ///
    /// Pure fd-table bookkeeping: 9P reads are positioned, so no Gofer
    /// round-trip is needed except for `SEEK_END` (file size via `Tgetattr`).
    fn sys_lseek(&self, t: &Task, fd: u64, offset: u64, whence: u64) -> Response {
        let fd = fd as u32 as i32;
        let offset = offset as i64;
        let mut fs = t.proc_.files.lock().unwrap();
        match fs.get_mut(fd) {
            Some(FdEntry::File { file }) => {
                let mut cur = file.offset.lock().unwrap();
                let base = match whence as i32 {
                    libc::SEEK_SET => 0i64,
                    libc::SEEK_CUR => *cur as i64,
                    libc::SEEK_END => {
                        let stat = match self.gofer.lock().unwrap().getattr_fid(file.fid) {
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
            Some(FdEntry::Dir { file, .. }) => {
                // lseek(dir, 0, SEEK_SET) is rewinddir(3).
                if offset == 0 && whence as i32 == libc::SEEK_SET {
                    *file.offset.lock().unwrap() = 0;
                    Response::ReturnValue(0)
                } else {
                    Response::ReturnErrno(errno::ESPIPE)
                }
            }
            Some(FdEntry::MemFile(state)) => {
                let state = state.clone();
                let mut st = state.lock().unwrap();
                let size = st.content.len() as i64;
                let base = match whence as i32 {
                    libc::SEEK_SET => 0,
                    libc::SEEK_CUR => st.offset as i64,
                    libc::SEEK_END => size,
                    _ => return Response::ReturnErrno(errno::EINVAL),
                };
                let new = base.saturating_add(offset);
                if new < 0 {
                    return Response::ReturnErrno(errno::EINVAL);
                }
                st.offset = new as u64;
                Response::ReturnValue(new)
            }
            Some(FdEntry::Stdio { .. })
            | Some(FdEntry::PipeRead { .. })
            | Some(FdEntry::PipeWrite { .. })
            | Some(FdEntry::EventFd(_))
            | Some(FdEntry::TimerFd(_))
            | Some(FdEntry::SignalFd(_))
            | Some(FdEntry::EpollFd(_))
            | Some(FdEntry::Socket(_)) => Response::ReturnErrno(errno::ESPIPE),
            _ => Response::ReturnErrno(errno::EBADF),
        }
    }

    /// `fstat(fd, struct stat *)` — `man 2 fstat`.
    fn sys_fstat(&self, t: &Task, fd: u64, statbuf: u64) -> Response {
        let fd = fd as u32 as i32;
        let stat_bytes: Vec<u8> = {
            let fs = t.proc_.files.lock().unwrap();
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
                Some(FdEntry::File { file }) | Some(FdEntry::Dir { file, .. }) => {
                    match self.gofer.lock().unwrap().getattr_fid(file.fid) {
                        Ok(s) => s,
                        Err(e) => return Response::ReturnErrno(errno_of(&e)),
                    }
                }
                Some(FdEntry::Socket(_)) => {
                    // Sockets have no Gofer stat; synthesize a minimal
                    // S_IFSOCK struct stat (glibc only checks the type).
                    drop(fs);
                    fake_stat(libc::S_IFSOCK, 0)
                }
                Some(FdEntry::PipeRead { .. }) | Some(FdEntry::PipeWrite { .. }) => {
                    drop(fs);
                    fake_stat(libc::S_IFIFO, 0)
                }
                Some(FdEntry::MemFile(state)) => {
                    let size = state.lock().unwrap().content.len() as u64;
                    drop(fs);
                    fake_stat(libc::S_IFREG, size)
                }
                Some(FdEntry::EventFd(_))
                | Some(FdEntry::TimerFd(_))
                | Some(FdEntry::SignalFd(_))
                | Some(FdEntry::EpollFd(_)) => {
                    // Linux reports anon-inode fds as FIFOs.
                    drop(fs);
                    fake_stat(libc::S_IFIFO, 0)
                }
                _ => return Response::ReturnErrno(errno::EBADF),
            }
        };
        match child_mem::write(t.mem_pid(), statbuf, &stat_bytes) {
            Ok(()) => Response::ReturnValue(0),
            Err(e) => Response::ReturnErrno(errno_of(&e)),
        }
    }

    /// `newfstatat(dirfd, path, statbuf, flags)` — `man 2 stat`.
    ///
    /// `AT_EMPTY_PATH` + empty path is `fstat`; otherwise the path resolves
    /// virtually and the Gofer stats it (`AT_SYMLINK_NOFOLLOW` honored).
    /// Stage 4: paths under /proc and /sys are Sentry-synthesized.
    fn sys_newfstatat(&self, t: &Task, dirfd: u64, path: u64, statbuf: u64, flags: u64) -> Response {
        let flags = flags as u32;
        let path_str = match child_mem::read_cstr(t.mem_pid(), path, 4096) {
            Ok(s) => s,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        if flags & microvisor_abi::AT_EMPTY_PATH != 0 && path_str.is_empty() {
            return self.sys_fstat(t, dirfd, statbuf);
        }
        let dirfd = dirfd as u32 as i32;
        let resolved = match t.proc_.files.lock().unwrap().resolve_at(dirfd, &path_str) {
            Ok(r) => r,
            Err(e) => return Response::ReturnErrno(e),
        };
        if procfs::is_virtual(&resolved) {
            return procfs::stat_path(t, &resolved, statbuf);
        }
        let nofollow = flags & microvisor_abi::AT_SYMLINK_NOFOLLOW != 0;
        let stat_bytes = match self.gofer.lock().unwrap().getattr_path(&resolved, nofollow) {
            Ok(s) => s,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        match child_mem::write(t.mem_pid(), statbuf, &stat_bytes) {
            Ok(()) => Response::ReturnValue(0),
            Err(e) => Response::ReturnErrno(errno_of(&e)),
        }
    }

    // -----------------------------------------------------------------------
    // File-system handlers (Stage 2, Stage 4 additions)
    // -----------------------------------------------------------------------

    /// `openat(dirfd, path, flags, mode)` — `man 2 openat`.
    ///
    /// The Sentry resolves the virtual path; paths under /proc and /sys are
    /// Sentry-synthesized (Stage 4); otherwise the Gofer opens the path
    /// confined (`RESOLVE_IN_ROOT`) and the result is installed in the fd
    /// table as a `File` or `Dir` entry (per the returned qid's type).
    /// `O_CLOEXEC`/`O_NONBLOCK`/`O_APPEND` are descriptor-level: masked out
    /// of the Gofer request, recorded in the fd slot.
    fn sys_openat(&self, t: &Task, dirfd: u64, path: u64, flags: u64, mode: u64) -> Response {
        let flags = flags as u32;
        let resolved = match self.resolve_path(t, dirfd, path) {
            Ok(r) => r,
            Err(e) => return Response::ReturnErrno(e),
        };

        // Descriptor-level flags never reach the Gofer/host open.
        let cloexec = flags & O_CLOEXEC != 0;
        let status = flags & (microvisor_abi::poll::O_NONBLOCK | microvisor_abi::poll::O_APPEND);
        let gofer_flags = flags & !(O_CLOEXEC | microvisor_abi::poll::O_NONBLOCK | microvisor_abi::poll::O_APPEND);

        if procfs::is_virtual(&resolved) {
            return procfs::open_path(self, t, &resolved, flags, statbuf_of(mode));
        }

        // The umask applies to created files (O_CREAT/O_TMPFILE).
        let mode = if gofer_flags & (libc::O_CREAT as u32) != 0 {
            let um = *t.proc_.umask.lock().unwrap();
            statbuf_of(mode) & !um
        } else {
            0
        };
        let (fid, qid) = match self.gofer.lock().unwrap().lopen(&resolved, gofer_flags, mode) {
            Ok(fq) => fq,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        let file = crate::p9client::OpenFile::new(fid, &self.gofer);
        let entry = if qid.qtype == 0x80 {
            FdEntry::Dir {
                file,
                path: resolved.clone(),
            }
        } else {
            FdEntry::File { file }
        };
        let fd = t
            .proc_
            .files
            .lock()
            .unwrap()
            .install_flags(entry, cloexec, status);
        trace!("openat({resolved:?}, flags={flags:#x}) -> fd {fd} (fid {fid})");
        Response::ReturnValue(i64::from(fd))
    }

    /// `getdents64(fd, dirp, count)` — `man 2 getdents64`.
    ///
    /// The Gofer returns raw host `linux_dirent64` records (already the
    /// child's ABI); the Sentry tracks the resume cookie (`d_off` of the
    /// last record) per fd and copies the batch into the child.
    fn sys_getdents64(&self, t: &Task, fd: u64, buf: u64, count: u64) -> Response {
        let fd = fd as u32 as i32;
        let fs = t.proc_.files.lock().unwrap();
        let file = match fs.get(fd) {
            Some(FdEntry::Dir { file, .. }) => file,
            Some(_) => return Response::ReturnErrno(errno::ENOTDIR),
            None => return Response::ReturnErrno(errno::EBADF),
        };
        let mut offset = file.offset.lock().unwrap();
        let data = match self
            .gofer
            .lock()
            .unwrap()
            .readdir(file.fid, *offset, count.min(65536) as u32)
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
        let mut last_off = *offset as i64;
        while pos + 19 <= data.len() {
            let reclen = u16::from_le_bytes([data[pos + 16], data[pos + 17]]) as usize;
            if reclen < 19 || pos + reclen > data.len() {
                break; // malformed tail; stop walking
            }
            last_off = i64::from_le_bytes(data[pos + 8..pos + 16].try_into().unwrap());
            pos += reclen;
        }
        *offset = last_off as u64;
        match child_mem::write(t.mem_pid(), buf, &data) {
            Ok(()) => Response::ReturnValue(data.len() as i64),
            Err(e) => Response::ReturnErrno(errno_of(&e)),
        }
    }

    /// `readlinkat(dirfd, path, buf, bufsiz)` — `man 2 readlinkat`.
    fn sys_readlinkat(&self, t: &Task, dirfd: u64, path: u64, buf: u64, bufsiz: u64) -> Response {
        let resolved = match self.resolve_path(t, dirfd, path) {
            Ok(r) => r,
            Err(e) => return Response::ReturnErrno(e),
        };
        if procfs::is_virtual(&resolved) {
            return procfs::readlink_path(t, &resolved, buf, bufsiz);
        }
        let target = match self.gofer.lock().unwrap().readlink(&resolved) {
            Ok(t) => t,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        // readlink does NOT NUL-terminate; it truncates to bufsiz.
        let bytes = target.as_bytes();
        let n = bytes.len().min(bufsiz as usize);
        match child_mem::write(t.mem_pid(), buf, &bytes[..n]) {
            Ok(()) => Response::ReturnValue(n as i64),
            Err(e) => Response::ReturnErrno(errno_of(&e)),
        }
    }

    /// `faccessat(dirfd, path, mode)` — `man 2 faccessat`.
    fn sys_faccessat(&self, t: &Task, dirfd: u64, path: u64, mode: u64) -> Response {
        let resolved = match self.resolve_path(t, dirfd, path) {
            Ok(r) => r,
            Err(e) => return Response::ReturnErrno(e),
        };
        match self.gofer.lock().unwrap().access(&resolved, mode as u32) {
            Ok(()) => Response::ReturnValue(0),
            Err(e) => Response::ReturnErrno(errno_of(&e)),
        }
    }

    /// `mkdirat(dirfd, path, mode)` — `man 2 mkdirat`.
    fn sys_mkdirat(&self, t: &Task, dirfd: u64, path: u64, mode: u64) -> Response {
        let resolved = match self.resolve_path(t, dirfd, path) {
            Ok(r) => r,
            Err(e) => return Response::ReturnErrno(e),
        };
        let mode = statbuf_of(mode) & !*t.proc_.umask.lock().unwrap();
        match self.gofer.lock().unwrap().mkdir(&resolved, mode) {
            Ok(()) => Response::ReturnValue(0),
            Err(e) => Response::ReturnErrno(errno_of(&e)),
        }
    }

    /// `unlinkat(dirfd, path, flags)` — `man 2 unlinkat` (also `rmdir` via
    /// `AT_REMOVEDIR`).
    fn sys_unlinkat(&self, t: &Task, dirfd: u64, path: u64, flags: u64) -> Response {
        let resolved = match self.resolve_path(t, dirfd, path) {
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
    fn sys_brk(&self, t: &Task, addr: u64) -> Response {
        let mut mem = t.proc_.mem.lock().unwrap();
        let new = mem.brk.brk(addr);
        trace!("brk({addr:#x}) -> {new:#x}");
        Response::ReturnValue(new as i64)
    }

    /// `mmap(addr, len, prot, flags, fd, offset)` — `man 2 mmap`.
    ///
    /// Stage 2 supports anonymous private mappings from the arena. File
    /// mappings arrive with a later stage (`ENODEV` for now); `PROT_EXEC` is
    /// denied (W^X policy); `MAP_FIXED` works only inside the arena.
    fn sys_mmap(&self, t: &Task, addr: u64, len: u64, prot: u64, flags: u64, fd: u64) -> Response {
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
        let mut mem = t.proc_.mem.lock().unwrap();
        if flags & microvisor_abi::MAP_FIXED != 0 {
            let range = crate::mem::Range { start: addr, len };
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
    fn sys_munmap(&self, t: &Task, addr: u64, len: u64) -> Response {
        if len == 0 || addr != microvisor_abi::page_floor(addr) {
            return Response::ReturnErrno(errno::EINVAL);
        }
        let range = crate::mem::Range { start: addr, len };
        let mut mem = t.proc_.mem.lock().unwrap();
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
    fn sys_mprotect(&self, t: &Task, addr: u64, len: u64, prot: u64) -> Response {
        let range = crate::mem::Range { start: addr, len };
        let mem = t.proc_.mem.lock().unwrap();
        let in_arena = mem.mmap_arena.contains(&range) || mem.brk.arena().contains(&range);
        drop(mem);
        if in_arena && prot as u32 & microvisor_abi::PROT_EXEC != 0 {
            trace!("mprotect({addr:#x}, {len:#x}, +EXEC) in arena denied -> EPERM");
            return Response::ReturnErrno(errno::EPERM);
        }
        Response::Continue
    }
}

/// Build a minimal zeroed `struct stat` with the given mode/type and size —
/// the Sentry's synthesized fds (sockets, pollables, /proc files) have no
/// Gofer stat, and glibc mostly checks `st_mode`/`st_size`.
fn fake_stat(mode: u32, size: u64) -> Vec<u8> {
    // SAFETY: zeroed stat is a valid value to fill fields of.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    st.st_mode = mode as libc::mode_t;
    st.st_size = size as i64;
    // SAFETY: reading the bytes of a valid struct stat.
    unsafe { std::slice::from_raw_parts(&st as *const libc::stat as *const u8, size_of::<libc::stat>()) }.to_vec()
}

/// The mode argument is a C `int` in all *at syscalls: decode at 32-bit
/// width so zero-extended garbage from the child cannot set high bits.
fn statbuf_of(mode: u64) -> u32 {
    mode as u32
}

/// Extract a positive errno from an io::Error, defaulting to EINVAL.
pub(crate) fn errno_of(e: &io::Error) -> i32 {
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
        SYS_CLONE => "clone",
        SYS_FORK => "fork",
        SYS_VFORK => "vfork",
        SYS_EXECVE => "execve",
        SYS_WAIT4 => "wait4",
        SYS_WAITID => "waitid",
        SYS_KILL => "kill",
        SYS_TKILL => "tkill",
        SYS_TGKILL => "tgkill",
        SYS_RT_SIGACTION => "rt_sigaction",
        SYS_RT_SIGPROCMASK => "rt_sigprocmask",
        SYS_RT_SIGPENDING => "rt_sigpending",
        SYS_RT_SIGRETURN => "rt_sigreturn",
        SYS_RT_SIGSUSPEND => "rt_sigsuspend",
        SYS_SIGALTSTACK => "sigaltstack",
        SYS_PIPE => "pipe",
        SYS_PIPE2 => "pipe2",
        SYS_DUP => "dup",
        SYS_DUP2 => "dup2",
        SYS_DUP3 => "dup3",
        SYS_FCNTL => "fcntl",
        SYS_CHDIR => "chdir",
        SYS_FCHDIR => "fchdir",
        SYS_GETCWD => "getcwd",
        SYS_UMASK => "umask",
        SYS_EVENTFD2 => "eventfd2",
        SYS_TIMERFD_CREATE => "timerfd_create",
        SYS_TIMERFD_SETTIME => "timerfd_settime",
        SYS_TIMERFD_GETTIME => "timerfd_gettime",
        SYS_SIGNALFD4 => "signalfd4",
        SYS_EPOLL_CREATE1 => "epoll_create1",
        SYS_EPOLL_CTL => "epoll_ctl",
        SYS_EPOLL_WAIT => "epoll_wait",
        SYS_EPOLL_PWAIT => "epoll_pwait",
        SYS_ACCEPT4 => "accept4",
        SYS_CLONE3 => "clone3",
        SYS_NANOSLEEP => "nanosleep",
        SYS_CLOCK_NANOSLEEP => "clock_nanosleep",
        SYS_SCHED_YIELD => "sched_yield",
        SYS_GETTIMEOFDAY => "gettimeofday",
        SYS_TIMES => "times",
        SYS_GETRUSAGE => "getrusage",
        SYS_GETPGID => "getpgid",
        SYS_SETPGID => "setpgid",
        SYS_SETSID => "setsid",
        SYS_GETSID => "getsid",
        _ => return format!("sys_{nr}"),
    };
    name.to_string()
}
