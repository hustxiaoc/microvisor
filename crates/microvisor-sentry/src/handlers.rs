//! The syscall dispatch table and Stage 1's handlers.
//!
//! This is the seed of gVisor's
//! [`pkg/sentry/syscalls/linux`](https://github.com/google/gvisor/tree/master/pkg/sentry/syscalls/linux):
//! one explicit `match` from syscall number to handler. Per `AGENTS.md` the
//! table stays an exhaustive, macro-free `match` — every intercepted syscall
//! is one arm, and the default arm is `ENOSYS` plus a trace line, which is
//! also our discovery mechanism for what to implement next.
//!
//! ## The three response strategies (the Stage 1 lesson)
//!
//! Every handler answers a trapped syscall in one of three ways, and *which*
//! way is the interesting design decision:
//!
//! 1. **Virtualize** (`write`, `brk`, `mmap`, `munmap`, `fstat`): the
//!    supervisor performs the semantic itself — writing to its own copy of
//!    the fd, carving the pre-mapped arena — and injects the result. This is
//!    the gVisor ideal: the host kernel never sees the syscall.
//! 2. **CONTINUE** (`arch_prctl`, `exit_group`, identity syscalls): the
//!    effect is inherently tied to the calling thread or process (`fs_base`,
//!    thread bookkeeping, exiting), which the supervisor cannot perform
//!    remotely, so the real syscall executes in the child. gVisor avoids
//!    most of these by owning the whole address space; we accept them as
//!    documented divergences.
//! 3. **Refuse** (everything else): `ENOSYS`, so unimplemented surface fails
//!    loudly and traceably instead of leaking to the host.

use std::io;
use std::sync::Mutex;

use microvisor_abi::errno;
use microvisor_abi::syscall::*;

use crate::child_mem;
use crate::loader::LoadPlan;
use crate::mem::{Arena, BrkTracker, Range};
use crate::seccomp::{Notification, Response};
use crate::trace;

/// The sentry's mutable model of the sandbox's memory.
///
/// Both fields are initialized from the [`LoadPlan`] the child executed, so
/// the sentry's model and the child's real mappings agree by construction.
pub struct ToyMemory {
    /// The program break, backed by the pre-mapped brk arena.
    pub brk: BrkTracker,
    /// The anonymous-mmap free list, backed by the pre-mapped mmap arena.
    pub mmap_arena: Arena,
}

/// The Stage 1 "kernel": everything needed to answer one notification.
///
/// Shared by all worker-pool threads; the only mutable state (`ToyMemory`)
/// sits behind a `Mutex`, which is also what makes concurrent workers safe.
pub struct Kernel {
    /// PID of the sandboxed child (for `process_vm_*` memory access).
    child_pid: libc::pid_t,
    /// Memory model.
    mem: Mutex<ToyMemory>,
}

impl Kernel {
    /// Build the kernel state from the executed load plan.
    pub fn new(child_pid: libc::pid_t, plan: LoadPlan) -> Self {
        let mem = ToyMemory {
            brk: plan.brk,
            mmap_arena: Arena::new(plan.mmap_arena),
        };
        Self {
            child_pid,
            mem: Mutex::new(mem),
        }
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
            // -- Fully virtualized ------------------------------------------
            SYS_WRITE => self.sys_write(a[0], a[1], a[2]),
            SYS_WRITEV => self.sys_writev(a[0], a[1], a[2]),
            SYS_FSTAT => self.sys_fstat(a[0], a[1]),
            SYS_NEWFSTATAT => self.sys_newfstatat(a[0], a[1], a[2], a[3]),
            SYS_BRK => self.sys_brk(a[0]),
            SYS_MMAP => self.sys_mmap(a[0], a[1], a[2], a[3], a[4]),
            SYS_MUNMAP => self.sys_munmap(a[0], a[1]),
            SYS_MPROTECT => self.sys_mprotect(a[0], a[1], a[2]),

            // -- CONTINUE: must execute in the sandboxed thread --------------
            // arch_prctl(ARCH_SET_FS) installs the TLS pointer in the calling
            // thread; exit/exit_group end the calling thread/process; the
            // rest are per-thread kernel bookkeeping or harmless identity
            // queries. Stage 4 replaces the identity ones with virtual pids.
            SYS_EXIT
            | SYS_EXIT_GROUP
            | SYS_ARCH_PRCTL
            | SYS_SET_TID_ADDRESS
            | SYS_SET_ROBUST_LIST
            | SYS_RSEQ => Response::Continue,

            // -- CONTINUE: transparent pass-through for now ------------------
            // Identity/time/random queries whose real answers are fine for a
            // single-sandbox Stage 1; virtualized in later stages (Stage 4
            // for pids, Stage 5 for time/randomness).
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
    // Virtualized handlers
    // -----------------------------------------------------------------------

    /// `write(fd, buf, count)` — `man 2 write`.
    ///
    /// The supervisor reads `buf` out of the child and writes to *its own*
    /// fd with the same number. That identity is valid in Stage 1 because
    /// the child inherited 0/1/2 from us and can open nothing else; Stage 2
    /// replaces this with a real virtual fd table.
    fn sys_write(&self, fd: u64, buf: u64, count: u64) -> Response {
        let fd = match stdio_fd(fd) {
            Ok(fd) => fd,
            Err(e) => return Response::ReturnErrno(e),
        };
        let data = match child_mem::read(self.child_pid, buf, count) {
            Ok(d) => d,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        // SAFETY: `data` is valid for its length; the supervisor performs the
        // I/O on the sandbox's behalf — this is the virtualization.
        let n = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
        if n < 0 {
            return Response::ReturnErrno(errno_of(&io::Error::last_os_error()));
        }
        trace!("write(fd={fd}) -> {n}");
        Response::ReturnValue(n as i64)
    }

    /// `writev(fd, iovec, iovcnt)` — `man 2 writev`. Same fd identity rule as
    /// `write`; gathers the child's buffers and issues one real `writev`.
    fn sys_writev(&self, fd: u64, iov_ptr: u64, iovcnt: u64) -> Response {
        let fd = match stdio_fd(fd) {
            Ok(fd) => fd,
            Err(e) => return Response::ReturnErrno(e),
        };
        // The kernel caps iovcnt at IOV_MAX (1024); mirror that.
        if iovcnt == 0 || iovcnt > 1024 {
            return Response::ReturnErrno(errno::EINVAL);
        }
        // Each struct iovec is { void *iov_base; size_t iov_len; } = 16 bytes.
        let raw = match child_mem::read(self.child_pid, iov_ptr, iovcnt * 16) {
            Ok(d) => d,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        let mut pieces = Vec::with_capacity(iovcnt as usize);
        for i in 0..iovcnt as usize {
            let base = u64::from_le_bytes(raw[i * 16..i * 16 + 8].try_into().unwrap());
            let len = u64::from_le_bytes(raw[i * 16 + 8..i * 16 + 16].try_into().unwrap());
            match child_mem::read(self.child_pid, base, len) {
                Ok(d) => pieces.push(d),
                Err(e) => return Response::ReturnErrno(errno_of(&e)),
            }
        }
        let iovecs: Vec<libc::iovec> = pieces
            .iter()
            .map(|p| libc::iovec {
                iov_base: p.as_ptr() as *mut libc::c_void,
                iov_len: p.len(),
            })
            .collect();
        // SAFETY: `iovecs` borrows `pieces`, which outlives the call.
        let n = unsafe { libc::writev(fd, iovecs.as_ptr(), iovecs.len() as i32) };
        if n < 0 {
            return Response::ReturnErrno(errno_of(&io::Error::last_os_error()));
        }
        trace!("writev(fd={fd}) -> {n}");
        Response::ReturnValue(n as i64)
    }

    /// `fstat(fd, struct stat *)` — `man 2 fstat`.
    ///
    /// Minimal Stage 1 version: glibc's stdio calls this on stdout before the
    /// first `printf` (to pick buffering), so it cannot wait for Stage 2.
    /// We `fstat` the supervisor's identically-numbered fd and copy the
    /// 144-byte `struct stat` into the child's buffer.
    fn sys_fstat(&self, fd: u64, statbuf: u64) -> Response {
        let fd = match stdio_fd(fd) {
            Ok(fd) => fd,
            Err(e) => return Response::ReturnErrno(e),
        };
        // SAFETY: zeroed stat is a valid out-buffer for fstat.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: fd is one of our own stdio fds; `st` is valid.
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            return Response::ReturnErrno(errno_of(&io::Error::last_os_error()));
        }
        // SAFETY (write target): the child passed `statbuf` as writable; an
        // unmapped buffer yields EFAULT from the copy, which we return.
        let bytes = unsafe {
            std::slice::from_raw_parts(&st as *const libc::stat as *const u8, size_of::<libc::stat>())
        };
        match child_mem::write(self.child_pid, statbuf, bytes) {
            Ok(()) => Response::ReturnValue(0),
            Err(e) => Response::ReturnErrno(errno_of(&e)),
        }
    }

    /// `newfstatat(dirfd, path, statbuf, flags)` — `man 2 stat`.
    ///
    /// Stage 1 supports only the `AT_EMPTY_PATH` form with an empty path,
    /// which is `fstat(dirfd)` in disguise — this is how modern glibc stdio
    /// stats stdout (`newfstatat(1, "", ..., AT_EMPTY_PATH)`), so the hello
    /// milestone depends on it. Real path resolution is Stage 2's VFS work.
    fn sys_newfstatat(&self, dirfd: u64, path: u64, statbuf: u64, flags: u64) -> Response {
        /// `AT_EMPTY_PATH` (`uapi/linux/fcntl.h`): operate on the fd itself.
        const AT_EMPTY_PATH: u64 = 0x1000;
        let path_str = match child_mem::read_cstr(self.child_pid, path, 4096) {
            Ok(s) => s,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        if flags & AT_EMPTY_PATH != 0 && path_str.is_empty() {
            trace!("newfstatat({dirfd}, \"\", AT_EMPTY_PATH) == fstat({dirfd})");
            return self.sys_fstat(dirfd, statbuf);
        }
        trace!("newfstatat({dirfd}, {path_str:?}, flags={flags:#x}): path resolution is Stage 2 -> ENOSYS");
        Response::ReturnErrno(errno::ENOSYS)
    }

    /// `brk(addr)` — `man 2 brk`.
    ///
    /// Fully virtualized by the tracker: the kernel contract is "return the
    /// new break, or the current break on failure — never an errno". The
    /// memory is usable because the brk arena was pre-mapped by the loader.
    fn sys_brk(&self, addr: u64) -> Response {
        let mut mem = self.mem.lock().unwrap();
        let new = mem.brk.brk(addr);
        trace!("brk({addr:#x}) -> {new:#x}");
        Response::ReturnValue(new as i64)
    }

    /// `mmap(addr, len, prot, flags, fd, offset)` — `man 2 mmap`.
    ///
    /// Stage 1 supports anonymous private mappings, served from the pre-mapped
    /// arena by the toy allocator. Documented restrictions (all logged):
    /// - no file mappings yet (`ENODEV`; they arrive with the Stage 2 VFS);
    /// - no `PROT_EXEC` (`EPERM`): arena pages are data — a first W^X policy;
    /// - `MAP_FIXED` only inside the arena (`ENOMEM` otherwise).
    fn sys_mmap(&self, addr: u64, len: u64, prot: u64, flags: u64, fd: u64) -> Response {
        let prot = prot as u32;
        let flags = flags as u32;
        // The fd argument is a C `int`: only the low 32 bits are meaningful.
        // glibc passes -1 sign-extended *or* zero-extended depending on the
        // call site, so decode via i32 truncation, never as a full i64
        // (observing 0x00000000ffffffff for "fd = -1" is normal).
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
            let range = Range {
                start: addr,
                len,
            };
            if mem.mmap_arena.alloc_at(range) {
                trace!("mmap MAP_FIXED({addr:#x}, {len:#x}) -> {addr:#x}");
                return Response::ReturnValue(addr as i64);
            }
            trace!("mmap MAP_FIXED({addr:#x}, {len:#x}) outside arena -> ENOMEM");
            return Response::ReturnErrno(errno::ENOMEM);
        }
        // Hints are advisory; we ignore them and allocate from the arena,
        // which the ABI explicitly permits for non-MAP_FIXED requests.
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

    /// `munmap(addr, len)` — `man 2 munmap`.
    ///
    /// Inside the arena this is a virtual free (pages stay mapped; the toy
    /// allocator reuses them). Outside the arena we CONTINUE, letting the
    /// child unmap its own non-arena memory (e.g. parts of its image) for
    /// real. Partial overlaps are rejected as malformed.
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
            // munmap of unmapped-but-valid arena memory is a no-op success,
            // exactly like the real kernel.
            trace!("munmap({addr:#x}, {len:#x}) -> virtual free");
            return Response::ReturnValue(0);
        }
        let brk_arena = mem.brk.arena();
        if brk_arena.overlaps(&range) || mem.mmap_arena.bounds().overlaps(&range) {
            // Partial overlap with an arena: neither virtualizable nor safe
            // to execute for real. The toy kernel refuses.
            trace!("munmap({addr:#x}, {len:#x}) partially overlaps an arena -> EINVAL");
            return Response::ReturnErrno(errno::EINVAL);
        }
        drop(mem);
        Response::Continue
    }

    /// `mprotect(addr, len, prot)` — `man 2 mprotect`.
    ///
    /// The pages already exist in the child, so the honest implementation is
    /// CONTINUE — with one policy check: adding `PROT_EXEC` to arena (data)
    /// pages is denied, completing the W^X stance started in `sys_mmap`.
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

/// Stage 1's entire fd policy: the sandbox may use only the stdio fds it
/// inherited. Returns the fd as `c_int` or `EBADF`.
fn stdio_fd(fd: u64) -> Result<libc::c_int, i32> {
    if fd <= 2 {
        Ok(fd as libc::c_int)
    } else {
        Err(errno::EBADF)
    }
}

/// Extract a positive errno from an io::Error, defaulting to EINVAL for
/// non-OS errors (should not happen on these paths).
fn errno_of(e: &io::Error) -> i32 {
    e.raw_os_error().unwrap_or(errno::EINVAL)
}

/// Human-readable name for trace lines; unknown numbers print as `sys_N`.
fn syscall_name(nr: i32) -> String {
    let name = match nr {
        SYS_READ => "read",
        SYS_WRITE => "write",
        SYS_CLOSE => "close",
        SYS_FSTAT => "fstat",
        SYS_MMAP => "mmap",
        SYS_MPROTECT => "mprotect",
        SYS_MUNMAP => "munmap",
        SYS_BRK => "brk",
        SYS_IOCTL => "ioctl",
        SYS_WRITEV => "writev",
        SYS_GETPID => "getpid",
        SYS_EXIT => "exit",
        SYS_UNAME => "uname",
        SYS_GETUID => "getuid",
        SYS_GETGID => "getgid",
        SYS_GETEUID => "geteuid",
        SYS_GETEGID => "getegid",
        SYS_GETPPID => "getppid",
        SYS_ARCH_PRCTL => "arch_prctl",
        SYS_GETTID => "gettid",
        SYS_EXIT_GROUP => "exit_group",
        SYS_SET_TID_ADDRESS => "set_tid_address",
        SYS_SET_ROBUST_LIST => "set_robust_list",
        SYS_RSEQ => "rseq",
        SYS_GETRANDOM => "getrandom",
        SYS_CLOCK_GETTIME => "clock_gettime",
        SYS_READLINK => "readlink",
        SYS_NEWFSTATAT => "newfstatat",
        SYS_PRLIMIT64 => "prlimit64",
        _ => return format!("sys_{nr}"),
    };
    name.to_string()
}
