//! Spawning and supervising the sandbox: the Sentry's runtime half.
//!
//! [`spawn`] performs the Stage 3 launch sequence:
//!
//! ```text
//! parent (CLI/Sentry, unfiltered)         children
//! -------------------------------         ------------------------
//! mmap(shared page)
//! socketpair() ──┐
//! fork() ───────►│ GOFER: serve 9P, confined to --root (openat2)
//! read ELF, compute LoadPlan
//! fork() ───────►│ SANDBOX: close(sentry's gofer socket)
//!                │   loader::load(plan)      (segments, arenas, stack)
//!                │   install trap-all filter (EMPTY allow-list)
//!                │   write notify-fd number into the shared page
//! pidfd_getfd ──►│   (steal the notification fd remotely)
//! Kernel::new    │   close(notify fd)   → trapped, answered CONTINUE
//! worker pool    │   jump_to_entry()    (never returns)
//!   9P client ═══╪══► GOFER (all host file I/O)
//!   netstack  ═══╪══► AF_PACKET (all host network I/O, Stage 3)
//! ```
//!
//! Design points:
//!
//! - **The filter allow-list is now EMPTY.** Stages 1–2 allowed `sendmsg` so
//!   the child could hand the notification fd to the parent over SCM_RIGHTS.
//!   Stage 3 removes even that: the child publishes the fd's *number* through
//!   a shared page, and the parent steals the fd with `pidfd_getfd(2)` —
//!   no syscall from the child required. Every syscall the sandbox makes is
//!   now mediated by the Sentry, which is what lets `sendmsg`/`recvmsg`
//!   themselves become virtualized socket calls.
//! - **Ordering is deadlock-free by construction.** The child's first
//!   post-filter syscall (`close(notify_fd)`) blocks inside the kernel until
//!   answered; the parent steals the fd *before* starting the worker pool,
//!   so the fd is guaranteed alive when `pidfd_getfd` runs, and the queued
//!   close is answered CONTINUE once the pool starts.
//! - **The Gofer is a separate process** forked before the sandbox; the
//!   sandbox child closes its inherited copy of the 9P socket pre-filter.
//! - **Worker pool with a dequeue lock** — see the Stage 1 document for why
//!   poll+RECV is serialized behind a mutex while dispatch runs in parallel.

use std::io;
use std::os::unix::io::RawFd;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::ExitStatus;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::{Duration, Instant};

use microvisor_abi::syscall::SYS_GETPID;

use crate::fs::FsState;
use crate::handlers::Kernel;
use crate::loader;
use crate::p9client::P9Client;
use crate::seccomp::{self, FilterPolicy, NotifyFd, Response};
use crate::trace;
use microvisor_abi::elf;
use microvisor_netstack::{NetConfig, NetStack};

/// `pidfd_open(2)` / `pidfd_getfd(2)` (`asm/unistd_64.h`). Not wrapped by
/// libc's function API, so we call them by number.
const SYS_PIDFD_OPEN: i64 = 434;
const SYS_PIDFD_GETFD: i64 = 438;

/// The shared page through which the child publishes its notification-fd
/// number: word 0 is the fd number (or -1 = not yet), word 1 is the ready
/// flag. `MAP_SHARED` anonymous memory is visible to both parent and child.
#[repr(C)]
struct HandoffPage {
    /// The notification fd's number in the child; -1 until written.
    notify_fd: AtomicI32,
    /// Set (release) once `notify_fd` is valid.
    ready: AtomicI32,
}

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
/// # Errors
/// ELF read/parse/layout failures, fork/filter/handoff/9P-handshake
/// failures. On failure the children are killed and reaped before returning.
pub fn spawn(
    program: &str,
    argv: &[String],
    envp: &[String],
    root: &Path,
    net: Option<&NetConfig>,
) -> io::Result<Sandbox> {
    // 1. Launcher duty: read and plan the ELF. (Sandbox-*initiated* file I/O
    //    goes through the Gofer; this read is the equivalent of runsc
    //    opening the binary.)
    let file_bytes = std::fs::read(program)?;
    let image = elf::parse(&file_bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let plan = loader::plan(&image)?;

    // 2. The netstack, if requested. Created before the sandbox fork, so the
    //    child must close its inherited copy of the AF_PACKET fd (a sandbox
    //    holding it could inject frames directly, bypassing the stack).
    let netstack = match net {
        Some(cfg) => Some(NetStack::new(cfg)?),
        None => None,
    };
    let net_fd = netstack.as_ref().map(|ns| ns.raw_fd());

    // 2. The shared handoff page (see HandoffPage). MAP_SHARED so the child's
    //    write is visible to us.
    // SAFETY: a fresh anonymous shared mapping of one page.
    let page = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            microvisor_abi::PAGE_SIZE as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if page == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    let handoff = page as *mut HandoffPage;
    // SAFETY: the page is mapped read/write for its full size.
    unsafe {
        (*handoff).notify_fd.store(-1, Ordering::Relaxed);
        (*handoff).ready.store(0, Ordering::Relaxed);
    }

    // 3. The Gofer, before the sandbox (the sandbox must never hold the 9P
    //    socket, so the pair exists before its fork and it closes its
    //    inherited copy pre-filter).
    let (gofer_pid, gofer_sock) = spawn_gofer(root)?;

    // 4. Fork the sandbox.
    // SAFETY: single-threaded at this point; the child path uses only
    // async-signal-safe calls plus allocations made safe by the absence of
    // other threads, and ends in jump_to_entry or _exit.
    let child = unsafe { libc::fork() };
    if child < 0 {
        let err = io::Error::last_os_error();
        unsafe {
            libc::close(gofer_sock);
            libc::munmap(page, microvisor_abi::PAGE_SIZE as usize);
        }
        return Err(err);
    }

    if child == 0 {
        // ------------------------------ sandbox ------------------------------
        // This branch never returns; every failure exits the process.
        let err = child_main(gofer_sock, net_fd, handoff, &image, &plan, argv, envp);
        // child_main returns only on failure.
        let msg = format!("microvisor-child: {err}\n");
        // SAFETY: msg is valid for its length; stderr is inherited.
        unsafe {
            libc::write(libc::STDERR_FILENO, msg.as_ptr().cast(), msg.len());
            libc::_exit(127);
        }
    }

    // ------------------------------ parent ------------------------------
    // 5. Steal the notification fd. pidfd_open gives us a handle to the
    //    child; we spin (bounded) until the child publishes the fd number,
    //    then duplicate the fd out of the child with pidfd_getfd. The child
    //    cannot have closed it yet: its close(2) traps and blocks until we
    //    answer, which only happens once the worker pool runs.
    let result = (|| -> io::Result<(RawFd, i32)> {
        // SAFETY: pidfd_open on our live child; flags must be 0.
        let pidfd = unsafe { libc::syscall(SYS_PIDFD_OPEN, child, 0) };
        if pidfd < 0 {
            return Err(io::Error::last_os_error());
        }
        let pidfd = pidfd as RawFd;

        // Bounded spin: the child needs milliseconds to load + install.
        let deadline = Instant::now() + Duration::from_secs(5);
        // SAFETY: the page is shared with the child and mapped for us.
        while unsafe { (*handoff).ready.load(Ordering::Acquire) } == 0 {
            if Instant::now() > deadline {
                unsafe {
                    libc::close(pidfd);
                }
                return Err(io::Error::other("child did not publish its notification fd"));
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        // SAFETY: ready flag observed with Acquire; the fd number write
        // happened-before it in the child.
        let notify_num = unsafe { (*handoff).notify_fd.load(Ordering::Relaxed) };

        // SAFETY: duplicate `notify_num` out of the child; flags must be 0.
        let stolen = unsafe { libc::syscall(SYS_PIDFD_GETFD, pidfd, notify_num, 0) };
        unsafe {
            libc::close(pidfd);
        }
        if stolen < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((stolen as RawFd, notify_num))
    })();

    // The shared page has done its job either way.
    unsafe {
        libc::munmap(page, microvisor_abi::PAGE_SIZE as usize);
    }

    let (notify_raw, child_notify_num) = match result {
        Ok(v) => v,
        Err(e) => {
            unsafe {
                libc::close(gofer_sock);
                libc::kill(child, libc::SIGKILL);
                libc::kill(gofer_pid, libc::SIGKILL);
                let mut status = 0;
                libc::waitpid(child, &mut status, 0);
                libc::waitpid(gofer_pid, &mut status, 0);
            }
            return Err(e);
        }
    };

    // 6. Wire up the kernel: the fd table starts with stdio plus the child's
    //    one real fd (its close must CONTINUE); file I/O goes to the Gofer.
    let notify = unsafe { NotifyFd::from_raw(notify_raw) };
    let fs = FsState::new(&[child_notify_num]);
    let client = P9Client::connect(gofer_sock)?;

    trace!(
        "sandbox spawned: child pid {}, gofer pid {}, entry {:#x}",
        child, gofer_pid, plan.entry
    );
    Ok(Sandbox {
        child_pid: child,
        notify,
        kernel: Arc::new(Kernel::new(child, plan, fs, client, netstack)),
        gofer_pid,
    })
}

/// The child's launch sequence; returns an error string only on failure
/// (success ends in `jump_to_entry`, which never returns).
fn child_main(
    gofer_sock: RawFd,
    net_fd: Option<RawFd>,
    handoff: *mut HandoffPage,
    image: &elf::ElfImage,
    plan: &loader::LoadPlan,
    argv: &[String],
    envp: &[String],
) -> String {
    // Close fds the sandbox must never hold, while close(2) is still native:
    // the Sentry's 9P socket (it could talk to the Gofer directly) and the
    // netstack's AF_PACKET fd (it could inject frames, bypassing the stack).
    // SAFETY: valid fds inherited across fork.
    unsafe {
        libc::close(gofer_sock);
        if let Some(fd) = net_fd {
            libc::close(fd);
        }
    }

    // Load the program: segments, arenas, initial stack. Pre-filter, so
    // ordinary syscalls still work.
    // SAFETY: plan was computed from this very image; after this call the
    // process's old runtime state is dead (we only filter + jump next).
    let loaded = match unsafe { loader::load(image, plan, argv, envp) } {
        Ok(l) => l,
        Err(e) => return format!("loader failed: {e}"),
    };

    // Install the trap-all filter with an EMPTY allow-list: every syscall
    // from here on is mediated by the Sentry.
    let notify = match seccomp::install_filter(FilterPolicy::TrapAllExcept(&[])) {
        Ok(n) => n,
        Err(e) => return format!("filter install failed: {e}"),
    };

    // Publish the fd number through the shared page (no syscall needed —
    // shared memory is just memory). The parent steals the fd with
    // pidfd_getfd before our close below is answered.
    // SAFETY: the page is mapped shared read/write in this process too.
    unsafe {
        (*handoff).notify_fd.store(notify.raw(), Ordering::Relaxed);
        (*handoff).ready.store(1, Ordering::Release);
    }

    // Close our copy of the notification fd. This TRAPS and blocks until the
    // Sentry answers CONTINUE — by which time the parent has already stolen
    // its own copy, so the listener survives in the Sentry only. A sandbox
    // holding the listener could answer its own syscalls (stage-0 lesson).
    // SAFETY: the fd is owned by this process.
    unsafe {
        libc::close(notify.raw());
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
