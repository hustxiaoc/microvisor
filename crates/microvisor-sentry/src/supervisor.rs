//! Spawning and supervising the sandbox: the Sentry's runtime half.
//!
//! [`spawn`] performs the Stage 1 launch sequence:
//!
//! ```text
//! parent (CLI, unfiltered)                child (future sandbox)
//! ------------------------                ------------------------
//! read ELF file, compute LoadPlan
//! socketpair(AF_UNIX) ──┐
//! fork() ──────────────►│ close(parent end)
//!                       │ loader::load(plan)      (segments, arenas, stack)
//!                       │ install trap-all filter (allow: sendmsg, close)
//! recvmsg ◄─────────────│ sendmsg(notify fd)      (SCM_RIGHTS handoff)
//! set O_NONBLOCK        │ close(notify fd), close(socket)
//! Kernel::new(plan)     │ jump_to_entry()         (never returns)
//! worker pool loop      │ ...program runs, every syscall trapped...
//! ```
//!
//! Two design points worth understanding:
//!
//! - **Why the child installs the filter, not the parent.** In Stage 0 the
//!   parent installed it and had to live under its own filter (no `getpid`,
//!   careful syscalls only). Here the child installs it *after* loading, so
//!   the parent stays unfiltered — free to print, allocate, and use any
//!   syscall the supervisor needs. The price is the SCM_RIGHTS handoff and
//!   the two-entry allow-list (`sendmsg` for the handoff itself, `close` so
//!   the child can drop its fd copies afterwards).
//! - **Why a worker pool, and why a dequeue lock.** All workers share one
//!   notification fd. `RECV` on an empty queue blocks, and whether
//!   `O_NONBLOCK` changes that is kernel-dependent (observed blocking on
//!   5.15), so workers serialize *poll + dequeue* behind one mutex and only
//!   dequeue when poll reports a queued notification — race-free on any
//!   kernel. Dispatch and respond run outside the lock, in parallel. A
//!   Stage 1 single-threaded sandbox serializes notifications anyway, but
//!   the pool is the shape the Sentry needs when Stage 4 brings threads
//!   (`AGENTS.md`: blocking OS threads, no async runtime).

use std::io;
use std::os::unix::io::RawFd;
use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use microvisor_abi::syscall::{SYS_CLOSE, SYS_GETPID, SYS_SENDMSG};

use crate::handlers::Kernel;
use crate::loader;
use crate::seccomp::{self, FilterPolicy, NotifyFd, Response};
use crate::trace;
use microvisor_abi::elf;

/// Syscalls the sandboxed child may execute natively *after* installing the
/// trap-all filter. Each is a deliberate, documented hole:
///
/// - `sendmsg`: required once, to hand the notification fd to the parent.
///   (A later stage will pass the fd before installing the filter instead.)
/// - `close`: required so the child can drop its copies of the notification
///   fd and the socket; also semantically harmless for inherited fds.
const SANDBOX_ALLOWLIST: &[i32] = &[SYS_SENDMSG, SYS_CLOSE];

/// A running sandbox: the child pid, the notification fd, and the kernel
/// state answering its syscalls.
pub struct Sandbox {
    /// PID of the sandboxed child.
    pub child_pid: libc::pid_t,
    notify: NotifyFd,
    kernel: Arc<Kernel>,
}

/// Read, parse, and launch `program` under the trap-all filter.
///
/// `argv`/`envp` become the sandbox's initial stack contents; `argv[0]`
/// should be `program`.
///
/// # Errors
/// ELF read/parse/layout failures, fork/filter/handoff failures. On any
/// error the child is reaped before returning.
pub fn spawn(program: &str, argv: &[String], envp: &[String]) -> io::Result<Sandbox> {
    // 1. Launcher duty: read and plan the ELF. (Sandbox-*initiated* file I/O
    //    goes through the Gofer from Stage 2; this read is the equivalent of
    //    runsc opening the binary.)
    let file_bytes = std::fs::read(program)?;
    let image = elf::parse(&file_bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let plan = loader::plan(&image)?;

    // 2. The handoff channel.
    let mut sv = [0; 2];
    // SAFETY: `sv` is a valid two-element array for socketpair to fill.
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let (parent_sock, child_sock) = (sv[0], sv[1]);

    // 3. Fork. The child never returns from its branch.
    // SAFETY: single-threaded at this point; the child path uses only
    // async-signal-safe calls plus allocations made safe by the absence of
    // other threads, and ends in jump_to_entry or _exit.
    let child = unsafe { libc::fork() };
    if child < 0 {
        let err = io::Error::last_os_error();
        unsafe {
            libc::close(parent_sock);
            libc::close(child_sock);
        }
        return Err(err);
    }

    if child == 0 {
        // ------------------------------ child ------------------------------
        // This branch never returns; every failure exits the process.
        let code = child_main(child_sock, parent_sock, &image, &plan, argv, envp);
        // child_main returns only on failure.
        let msg = format!("microvisor-child: {code}\n");
        // SAFETY: msg is valid for its length; stderr is inherited.
        unsafe {
            libc::write(libc::STDERR_FILENO, msg.as_ptr().cast(), msg.len());
            libc::_exit(127);
        }
    }

    // ------------------------------ parent ------------------------------
    // SAFETY: parent closes its copy of the child's socket end.
    unsafe {
        libc::close(child_sock);
    }

    // 4. Receive the notification fd (bounded wait: a stuck child must not
    //    hang the launcher).
    let notify_raw = match recv_fd_with_timeout(parent_sock, Duration::from_secs(5)) {
        Ok(fd) => fd,
        Err(e) => {
            unsafe {
                libc::close(parent_sock);
                libc::kill(child, libc::SIGKILL);
                let mut status = 0;
                libc::waitpid(child, &mut status, 0);
            }
            return Err(io::Error::other(format!(
                "child did not hand off the notification fd: {e}"
            )));
        }
    };
    unsafe {
        libc::close(parent_sock);
    }

    let notify = unsafe { NotifyFd::from_raw(notify_raw) };

    trace!(
        "sandbox spawned: child pid {}, entry {:#x}",
        child, plan.entry
    );
    Ok(Sandbox {
        child_pid: child,
        notify,
        kernel: Arc::new(Kernel::new(child, plan)),
    })
}

/// The child's launch sequence; returns an error string only on failure
/// (success ends in `jump_to_entry`, which never returns).
fn child_main(
    child_sock: RawFd,
    parent_sock: RawFd,
    image: &elf::ElfImage,
    plan: &loader::LoadPlan,
    argv: &[String],
    envp: &[String],
) -> String {
    // Close the parent's socket end (ours is child_sock).
    // SAFETY: valid fd inherited across fork.
    unsafe {
        libc::close(parent_sock);
    }

    // Load the program: segments, arenas, initial stack. Pre-filter, so
    // ordinary syscalls still work.
    // SAFETY: plan was computed from this very image; after this call the
    // process's old runtime state is dead (we only filter + jump next).
    let loaded = match unsafe { loader::load(image, plan, argv, envp) } {
        Ok(l) => l,
        Err(e) => return format!("loader failed: {e}"),
    };

    // Install the trap-all filter. From here until the jump, only the
    // allow-listed syscalls (sendmsg, close) execute natively.
    let notify = match seccomp::install_filter(FilterPolicy::TrapAllExcept(SANDBOX_ALLOWLIST)) {
        Ok(n) => n,
        Err(e) => return format!("filter install failed: {e}"),
    };

    // Hand the notification fd to the parent.
    if let Err(e) = send_fd(child_sock, notify.raw()) {
        return format!("fd handoff failed: {e}");
    }

    // Drop our copies: a sandbox holding the listener fd could answer its
    // own syscalls (see the stage-0 document). Both closes are allow-listed.
    // SAFETY: both fds are owned by this process.
    unsafe {
        libc::close(notify.raw());
        libc::close(child_sock);
    }
    std::mem::forget(notify); // the fd is closed; do not let Drop close it again

    // Jump. Never returns.
    // SAFETY: the stack was built by loader::load; the filter is installed;
    // every fd the sandbox must not keep is closed.
    unsafe { loader::jump_to_entry(loaded.entry, loaded.stack_ptr) }
}

impl Sandbox {
    /// Run the worker pool until the child exits; returns its exit status.
    pub fn run(&self) -> io::Result<ExitStatus> {
        let worker_count = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .min(8);
        let shutdown = Arc::new(AtomicBool::new(false));
        // Serializes poll+RECV across workers. RECV blocks on an empty
        // queue and O_NONBLOCK support for it is kernel-dependent, so the
        // only race-free discipline is: whoever holds this lock polls, and
        // only dequeues when the poll says something is queued. Dispatch and
        // respond happen *outside* the lock, so workers still service
        // notifications in parallel.
        let recv_lock = Arc::new(std::sync::Mutex::new(()));

        let mut workers = Vec::with_capacity(worker_count);
        for id in 0..worker_count {
            let notify_raw = self.notify.raw();
            let kernel = Arc::clone(&self.kernel);
            let shutdown = Arc::clone(&shutdown);
            let recv_lock = Arc::clone(&recv_lock);
            workers.push(std::thread::spawn(move || {
                worker_loop(id, notify_raw, kernel, shutdown, recv_lock);
            }));
        }

        // The main thread reaps; workers notice via the shutdown flag.
        let status = waitpid_blocking(self.child_pid)?;
        trace!("child {} exited: {status:?}", self.child_pid);
        shutdown.store(true, Ordering::Relaxed);
        for w in workers {
            let _ = w.join();
        }
        Ok(status)
    }
}

/// One worker's loop: acquire the dequeue lock, poll, dequeue at most one
/// notification, release the lock, then dispatch and respond in parallel
/// with the other workers. Exits on the shutdown flag or a dead channel.
fn worker_loop(
    id: usize,
    notify_raw: RawFd,
    kernel: Arc<Kernel>,
    shutdown: Arc<AtomicBool>,
    recv_lock: Arc<std::sync::Mutex<()>>,
) {
    trace!("worker {id} started");
    while !shutdown.load(Ordering::Relaxed) {
        let notif = {
            let _guard = recv_lock.lock().unwrap();
            match poll_readable(notify_raw, 100) {
                Ok(true) => {
                    // Readable under the lock == a notification is queued and
                    // no other worker can take it, so this RECV cannot block.
                    match seccomp::recv_notification(notify_raw) {
                        Ok(n) => Some(n),
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => None,
                        Err(e) => {
                            trace!("worker {id}: recv failed ({e}); exiting");
                            return;
                        }
                    }
                }
                Ok(false) => None, // timeout: re-check shutdown
                Err(e) => {
                    trace!("worker {id}: poll failed ({e}); exiting");
                    return;
                }
            }
        }; // lock released here
        if let Some(notif) = notif {
            let response = kernel.dispatch(&notif);
            answer(notify_raw, notif.id, response);
        }
    }
    trace!("worker {id} stopped");
}

/// Send a response, tolerating the child having died in the meantime (see
/// the stage-0 document for the ID_VALID/ENOENT race).
fn answer(notify_raw: RawFd, id: u64, response: Response) {
    if !seccomp::notification_id_valid(notify_raw, id) {
        return;
    }
    if let Err(e) = seccomp::respond(notify_raw, id, response)
        && e.raw_os_error() != Some(libc::ENOENT)
    {
        trace!("respond failed: {e}");
    }
}

/// Blocking waitpid with EINTR retry.
fn waitpid_blocking(pid: libc::pid_t) -> io::Result<ExitStatus> {
    let mut status = 0;
    loop {
        // SAFETY: `status` is a valid out-int; blocking wait for our child.
        let ret = unsafe { libc::waitpid(pid, &mut status, 0) };
        if ret == pid {
            return Ok(ExitStatus::from_raw(status));
        }
        if ret < 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// SCM_RIGHTS fd passing
// ---------------------------------------------------------------------------

/// Send `fd` over the Unix socket `sock`, with one payload byte so the
/// receiver can distinguish a real message from EOF.
fn send_fd(sock: RawFd, fd: RawFd) -> io::Result<()> {
    let mut payload = b'F';
    let mut iov = libc::iovec {
        iov_base: (&mut payload as *mut u8).cast(),
        iov_len: 1,
    };
    // One control message carrying one fd: CMSG_LEN(sizeof(int)) bytes,
    // rounded up by CMSG_SPACE for the buffer.
    let mut control = [0u8; 64];
    // SAFETY: all pointers reference stack variables that outlive the call;
    // CMSG_* helpers compute in-bounds offsets for a buffer this size.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(size_of::<libc::c_int>() as u32) as usize;
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<libc::c_int>() as u32) as usize;
        std::ptr::copy_nonoverlapping(
            &fd as *const libc::c_int as *const u8,
            libc::CMSG_DATA(cmsg),
            size_of::<libc::c_int>(),
        );
        if libc::sendmsg(sock, &msg, 0) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Receive one fd over `sock`, waiting at most `timeout`. Errors on timeout,
/// EOF (child died before the handoff), or a malformed message.
fn recv_fd_with_timeout(sock: RawFd, timeout: Duration) -> io::Result<RawFd> {
    // SO_RCVTIMEO bounds the wait; the child has 5 seconds to load+handoff.
    let tv = libc::timeval {
        tv_sec: timeout.as_secs() as libc::time_t,
        tv_usec: 0,
    };
    // SAFETY: setsockopt on a live socket with a valid timeval.
    if unsafe {
        libc::setsockopt(
            sock,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const libc::timeval as *const libc::c_void,
            size_of::<libc::timeval>() as libc::socklen_t,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }

    let mut payload = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let mut control = [0u8; 64];
    // SAFETY: same stack-buffer discipline as send_fd.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = control.len();
        let n = libc::recvmsg(sock, &mut msg, 0);
        if n <= 0 {
            // 0 = EOF (child exited before handoff); <0 = error/timeout.
            return Err(if n == 0 {
                io::Error::other("socket closed before handoff")
            } else {
                io::Error::last_os_error()
            });
        }
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null()
            || (*cmsg).cmsg_level != libc::SOL_SOCKET
            || (*cmsg).cmsg_type != libc::SCM_RIGHTS
        {
            return Err(io::Error::other("handoff message carried no fd"));
        }
        let mut fd: libc::c_int = -1;
        std::ptr::copy_nonoverlapping(
            libc::CMSG_DATA(cmsg),
            &mut fd as *mut libc::c_int as *mut u8,
            size_of::<libc::c_int>(),
        );
        if fd < 0 {
            return Err(io::Error::other("handoff delivered an invalid fd"));
        }
        Ok(fd)
    }
}

/// Wait up to `timeout_ms` for `fd` to become readable.
fn poll_readable(fd: RawFd, timeout_ms: i32) -> io::Result<bool> {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `pfd` is a valid one-element pollfd array for the call.
    let ret = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ret > 0 && pfd.revents & libc::POLLIN != 0)
}

// ---------------------------------------------------------------------------
// Stage 0 milestone demo (kept green across the restructure)
// ---------------------------------------------------------------------------

/// The Stage 0 milestone, unchanged in behavior: a child's `getpid` returns
/// a value the supervisor invented. Uses `FilterPolicy::TrapOnly` — the
/// parent installs the filter and self-restricts, exactly as documented in
/// `docs/stages/stage-0-foundations.md`.
pub fn demo_getpid() -> io::Result<()> {
    /// x86_64 `__NR_getpid`.
    const NR_GETPID: i32 = SYS_GETPID;
    /// Impossible pid (above the kernel's 2^22 pid_max ceiling).
    const FAKE_PID: i64 = 4_242_424;

    let notify = seccomp::install_filter(FilterPolicy::TrapOnly(&[NR_GETPID]))?;
    // FROM HERE ON this process is under its own filter: no getpid below.
    // SAFETY: single-threaded fork; child uses only safe-in-fork calls.
    let child = unsafe { libc::fork() };
    if child < 0 {
        return Err(io::Error::last_os_error());
    }
    if child == 0 {
        // SAFETY: valid inherited fd; see stage-0 doc for why we close it.
        unsafe {
            libc::close(notify.raw());
        }
        // SAFETY: gettid/getpid take no arguments.
        let real = unsafe { libc::syscall(libc::SYS_gettid) };
        let faked = unsafe { libc::syscall(libc::SYS_getpid) };
        let msg = format!(
            "child:      gettid() = {real} (not filtered: real kernel value)\n\
             child:      getpid() = {faked} (filtered: value injected by supervisor)\n"
        );
        // SAFETY: msg valid for its length; _exit skips libc cleanup.
        unsafe {
            libc::write(libc::STDOUT_FILENO, msg.as_ptr().cast(), msg.len());
            libc::_exit(0);
        }
    }

    // Parent: single-threaded supervision loop (pool unnecessary for one call).
    loop {
        if let Some(status) = try_reap(child)? {
            println!("supervisor: child exited ({status:?})");
            println!();
            println!("milestone: the child's getpid() returned {FAKE_PID}, a value the kernel never");
            println!("chose — the supervisor intercepted the syscall and wrote the result.");
            return Ok(());
        }
        if !poll_readable(notify.raw(), 100)? {
            continue;
        }
        let notif = match seccomp::recv_notification(notify.raw()) {
            Ok(n) => n,
            // Single consumer, so a readable poll guarantees RECV returns;
            // only EINTR needs a retry.
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if notif.data.nr == NR_GETPID {
            println!(
                "supervisor: trapped getpid from pid {} (notification id {}), injecting {FAKE_PID}",
                notif.pid, notif.id
            );
            answer(notify.raw(), notif.id, Response::ReturnValue(FAKE_PID));
        } else {
            answer(notify.raw(), notif.id, Response::ReturnErrno(microvisor_abi::errno::ENOSYS));
        }
    }
}

/// Non-blocking reap for the demo loop.
fn try_reap(pid: libc::pid_t) -> io::Result<Option<ExitStatus>> {
    let mut status = 0;
    // SAFETY: `status` valid; WNOHANG returns 0 while the child runs.
    let ret = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((ret != 0).then(|| ExitStatus::from_raw(status)))
}
