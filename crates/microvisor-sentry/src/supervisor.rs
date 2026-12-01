//! Spawning and supervising the sandbox: the Sentry's runtime half.
//!
//! [`spawn`] performs the Stage 2 launch sequence:
//!
//! ```text
//! parent (CLI/Sentry, unfiltered)         children
//! -------------------------------         ------------------------
//! socketpair() ──┐
//! fork() ───────►│ GOFER: serve 9P, confined to --root (openat2)
//! read ELF, compute LoadPlan
//! socketpair() ──┐
//! fork() ───────►│ SANDBOX: close(sentry's gofer socket)
//!                │   loader::load(plan)      (segments, arenas, stack)
//!                │   install trap-all filter (allow: sendmsg only)
//! recvmsg ◄──────│   sendmsg(notify fd + fd numbers)  ← SCM_RIGHTS
//! Kernel::new    │   close(notify fd)   → trapped, answered CONTINUE
//! worker pool    │   close(socket)      → trapped, answered CONTINUE
//!   9P client ═══╪══► GOFER (all host file I/O)
//!   dispatch     │   jump_to_entry()     (never returns)
//! ```
//!
//! Design points:
//!
//! - **The child installs the filter, the parent stays unfiltered** — see
//!   the Stage 1 learning document. Stage 2 shrinks the allow-list to just
//!   `sendmsg`: `close` is now *trapped and virtualized*, because Gofer fds
//!   exist only in the Sentry's table. The child's two real pre-jump fds
//!   (notification fd, handoff socket) are registered as `RealFd` entries
//!   from the handoff payload, and closing them answers CONTINUE so the
//!   teardown really happens in the child.
//! - **The Gofer is a separate process** forked before the sandbox; the
//!   sandbox child never holds the 9P socket (it closes its inherited copy
//!   pre-filter), so the only path to host files is Sentry → 9P → Gofer.
//! - **Worker pool with a dequeue lock** — see the Stage 1 document for why
//!   poll+RECV is serialized behind a mutex (RECV blocks on empty queues and
//!   `O_NONBLOCK` support is kernel-dependent) while dispatch runs in
//!   parallel outside it.

use std::io;
use std::os::unix::io::RawFd;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::ExitStatus;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use microvisor_abi::syscall::{SYS_GETPID, SYS_SENDMSG};

use crate::fs::FsState;
use crate::handlers::Kernel;
use crate::loader;
use crate::p9client::P9Client;
use crate::seccomp::{self, FilterPolicy, NotifyFd, Response};
use crate::trace;
use microvisor_abi::elf;

/// Syscalls the sandboxed child may execute natively *after* installing the
/// trap-all filter. Stage 2 shrinks this to exactly one deliberate hole:
///
/// - `sendmsg`: required once, to hand the notification fd (and the fd
///   numbers the Sentry needs for `RealFd` bookkeeping) to the parent.
///
/// `close` left the list in Stage 2: it is now trapped and virtualized, with
/// CONTINUE reserved for the child's registered `RealFd` entries.
const SANDBOX_ALLOWLIST: &[i32] = &[SYS_SENDMSG];

/// A running sandbox: the child pid, the notification fd, the kernel state
/// answering its syscalls, and the Gofer process serving its files.
pub struct Sandbox {
    /// PID of the sandboxed child.
    pub child_pid: libc::pid_t,
    notify: NotifyFd,
    kernel: Arc<Kernel>,
    /// PID of the Gofer process (shut down and reaped at the end of `run`).
    gofer_pid: libc::pid_t,
}

/// Launch the Gofer process: fork, serve 9P confined to `root`, exit on EOF.
///
/// Returns (gofer pid, the Sentry's end of the 9P socket).
fn spawn_gofer(root: &Path) -> io::Result<(libc::pid_t, RawFd)> {
    let mut sv = [0; 2];
    // SAFETY: `sv` is a valid two-element array for socketpair to fill.
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let (sentry_end, gofer_end) = (sv[0], sv[1]);

    // SAFETY: single-threaded fork; the gofer child only closes fds, serves
    // 9P (allocating freely — no other threads exist), and _exits.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        let err = io::Error::last_os_error();
        unsafe {
            libc::close(sentry_end);
            libc::close(gofer_end);
        }
        return Err(err);
    }
    if pid == 0 {
        // ------------------------------ gofer ------------------------------
        // SAFETY: valid inherited fd.
        unsafe {
            libc::close(sentry_end);
        }
        let code = match microvisor_gofer::serve(gofer_end, root) {
            Ok(()) => 0, // clean EOF: the Sentry closed the connection
            Err(e) => {
                let msg = format!("microvisor-gofer: {e}\n");
                // SAFETY: msg is valid for its length; stderr is inherited.
                unsafe {
                    libc::write(libc::STDERR_FILENO, msg.as_ptr().cast(), msg.len());
                }
                1
            }
        };
        // SAFETY: terminate without running the parent's inherited libc
        // cleanup handlers.
        unsafe {
            libc::_exit(code);
        }
    }
    // SAFETY: parent closes its copy of the gofer's end.
    unsafe {
        libc::close(gofer_end);
    }
    Ok((pid, sentry_end))
}

/// Read, parse, and launch `program` under the trap-all filter, with the
/// Gofer serving `root` as the sandbox's file-system root.
///
/// `argv`/`envp` become the sandbox's initial stack contents; `argv[0]`
/// should be `program`.
///
/// # Errors
/// ELF read/parse/layout failures, fork/filter/handoff/9P-handshake
/// failures. On failure the children are killed and reaped before returning.
pub fn spawn(program: &str, argv: &[String], envp: &[String], root: &Path) -> io::Result<Sandbox> {
    // 1. Launcher duty: read and plan the ELF. (Sandbox-*initiated* file I/O
    //    goes through the Gofer; this read is the equivalent of runsc
    //    opening the binary.)
    let file_bytes = std::fs::read(program)?;
    let image = elf::parse(&file_bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let plan = loader::plan(&image)?;

    // 2. The Gofer, before the sandbox: the sandbox must never hold the 9P
    //    socket, so the pair exists before the sandbox fork and the child
    //    closes its inherited copy of the sentry end pre-filter.
    let (gofer_pid, gofer_sock) = spawn_gofer(root)?;

    // 3. The handoff channel.
    let mut sv = [0; 2];
    // SAFETY: `sv` is a valid two-element array for socketpair to fill.
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) } != 0 {
        let err = io::Error::last_os_error();
        unsafe {
            libc::close(gofer_sock);
        }
        return Err(err);
    }
    let (parent_sock, child_sock) = (sv[0], sv[1]);

    // 4. Fork the sandbox.
    // SAFETY: single-threaded at this point; the child path uses only
    // async-signal-safe calls plus allocations made safe by the absence of
    // other threads, and ends in jump_to_entry or _exit.
    let child = unsafe { libc::fork() };
    if child < 0 {
        let err = io::Error::last_os_error();
        unsafe {
            libc::close(parent_sock);
            libc::close(child_sock);
            libc::close(gofer_sock);
        }
        return Err(err);
    }

    if child == 0 {
        // ------------------------------ sandbox ------------------------------
        // This branch never returns; every failure exits the process.
        let err = child_main(child_sock, parent_sock, gofer_sock, &image, &plan, argv, envp);
        // child_main returns only on failure.
        let msg = format!("microvisor-child: {err}\n");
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

    // 5. Receive the notification fd plus the child's fd numbers (bounded
    //    wait: a stuck child must not hang the launcher).
    let handoff = match recv_fd_with_timeout(parent_sock, Duration::from_secs(5)) {
        Ok(h) => h,
        Err(e) => {
            unsafe {
                libc::close(parent_sock);
                libc::close(gofer_sock);
                libc::kill(child, libc::SIGKILL);
                libc::kill(gofer_pid, libc::SIGKILL);
                let mut status = 0;
                libc::waitpid(child, &mut status, 0);
                libc::waitpid(gofer_pid, &mut status, 0);
            }
            return Err(io::Error::other(format!(
                "child did not hand off the notification fd: {e}"
            )));
        }
    };
    unsafe {
        libc::close(parent_sock);
    }

    // 6. Wire up the kernel: the fd table starts with stdio plus the child's
    //    two real fds (their closes must CONTINUE); all file I/O goes to the
    //    Gofer through a fresh 9P client.
    let notify = unsafe { NotifyFd::from_raw(handoff.notify_fd) };
    let fs = FsState::new(&[handoff.child_notify_fd, handoff.child_sock_fd]);
    let client = P9Client::connect(gofer_sock)?;

    trace!(
        "sandbox spawned: child pid {}, gofer pid {}, entry {:#x}",
        child, gofer_pid, plan.entry
    );
    Ok(Sandbox {
        child_pid: child,
        notify,
        kernel: Arc::new(Kernel::new(child, plan, fs, client)),
        gofer_pid,
    })
}

/// The child's launch sequence; returns an error string only on failure
/// (success ends in `jump_to_entry`, which never returns).
fn child_main(
    child_sock: RawFd,
    parent_sock: RawFd,
    gofer_sock: RawFd,
    image: &elf::ElfImage,
    plan: &loader::LoadPlan,
    argv: &[String],
    envp: &[String],
) -> String {
    // Close fds the sandbox must never hold, while close(2) is still native:
    // the parent's handoff end and — critically — the Sentry's 9P socket. A
    // sandbox holding the 9P socket could talk to the Gofer directly,
    // bypassing every check the Sentry applies.
    // SAFETY: valid fds inherited across fork.
    unsafe {
        libc::close(parent_sock);
        libc::close(gofer_sock);
    }

    // Load the program: segments, arenas, initial stack. Pre-filter, so
    // ordinary syscalls still work.
    // SAFETY: plan was computed from this very image; after this call the
    // process's old runtime state is dead (we only filter + jump next).
    let loaded = match unsafe { loader::load(image, plan, argv, envp) } {
        Ok(l) => l,
        Err(e) => return format!("loader failed: {e}"),
    };

    // Install the trap-all filter. From here until the jump only sendmsg
    // executes natively; the two closes below now trap and are answered
    // CONTINUE (the fds are registered as RealFd entries).
    let notify = match seccomp::install_filter(FilterPolicy::TrapAllExcept(SANDBOX_ALLOWLIST)) {
        Ok(n) => n,
        Err(e) => return format!("filter install failed: {e}"),
    };

    // Hand the notification fd and both fd numbers to the parent.
    if let Err(e) = send_fd(child_sock, notify.raw(), child_sock) {
        return format!("fd handoff failed: {e}");
    }

    // Drop our copies of the notification fd and the handoff socket. These
    // closes trap; the Sentry answers CONTINUE so they really execute here.
    // The parent is already draining notifications, so this cannot deadlock.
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
    /// Shuts the Gofer down (EOF on the 9P socket) and reaps it.
    pub fn run(&self) -> io::Result<ExitStatus> {
        let worker_count = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .min(8);
        let shutdown = Arc::new(AtomicBool::new(false));
        // Serializes poll+RECV across workers; see the module docs.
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

        // Shut the Gofer down: closing the 9P socket gives it EOF, and it
        // exits; we reap it so no zombie outlives the sandbox.
        self.kernel.close_gofer();
        let mut gstatus = 0;
        // SAFETY: blocking reap of our own gofer child.
        unsafe {
            libc::waitpid(self.gofer_pid, &mut gstatus, 0);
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

/// What the handoff message carries: the notification fd itself (via
/// SCM_RIGHTS) plus, in the payload, the fd *numbers* it has in the child
/// and the number of the handoff socket — the Sentry registers both as
/// `RealFd` entries so their closes are answered CONTINUE.
struct Handoff {
    /// The received notification fd (in our table).
    notify_fd: RawFd,
    /// The notification fd's number in the child.
    child_notify_fd: i32,
    /// The handoff socket's number in the child.
    child_sock_fd: i32,
}

/// Send `fd` over the Unix socket `sock`, with an 8-byte payload carrying
/// the child's fd numbers (see [`Handoff`]).
fn send_fd(sock: RawFd, fd: RawFd, child_sock_fd: RawFd) -> io::Result<()> {
    let mut payload = [0u8; 8];
    payload[..4].copy_from_slice(&fd.to_le_bytes());
    payload[4..].copy_from_slice(&child_sock_fd.to_le_bytes());
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: payload.len(),
    };
    // One control message carrying one fd: CMSG_SPACE rounds the buffer.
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

/// Receive the handoff message, waiting at most `timeout`. Errors on
/// timeout, EOF (child died before the handoff), or a malformed message.
fn recv_fd_with_timeout(sock: RawFd, timeout: Duration) -> io::Result<Handoff> {
    // SO_RCVTIMEO bounds the wait; the child has seconds to load+handoff.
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

    let mut payload = [0u8; 8];
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: payload.len(),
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
        if n != 8 {
            return Err(io::Error::other(format!(
                "short handoff payload: {n} bytes"
            )));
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
        Ok(Handoff {
            notify_fd: fd,
            child_notify_fd: i32::from_le_bytes(payload[..4].try_into().unwrap()),
            child_sock_fd: i32::from_le_bytes(payload[4..].try_into().unwrap()),
        })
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
// Stage 0 milestone demo (kept green across the restructures)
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
