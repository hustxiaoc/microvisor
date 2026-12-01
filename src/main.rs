//! `microvisor` command-line interface — Stage 0 skeleton.
//!
//! Two subcommands exist at this stage:
//!
//! * `demo-getpid` — the Stage 0 milestone: run a child whose `getpid` is
//!   intercepted and answered with a value *we* invented, proving the whole
//!   seccomp-notify supervision path end to end.
//! * `run -- <cmd> [args…]` — spawn an arbitrary command under the same
//!   filter, answering `getpid` transparently. This is the seed of the real
//!   `microvisor run` that later stages grow into a full sandbox launcher.
//!
//! Topology: the process that installs the filter *becomes* the supervisor
//! and forks the future sandbox child. Filters are inherited across `fork(2)`
//! and preserved across `execve(2)`, so the child — and all of its
//! descendants — are born supervised, while the parent holds the
//! notification fd that lets it answer their trapped syscalls.

mod seccomp;
mod supervisor;

use std::ffi::CString;
use std::io;
use std::process::ExitCode;

/// Syscall number of `getpid` on x86_64 (`asm/unistd_64.h`: `__NR_getpid 39`).
/// Hard-coding is safe only because our BPF filter kills any non-x86_64
/// caller before the number is ever compared (see `seccomp` module docs).
pub(crate) const SYS_GETPID_X86_64: i32 = 39;

/// The pid injected in `demo-getpid`. Chosen to be *impossible*: the kernel
/// caps pid_max at 2^22 = 4194304 (`pid_max` itself is usually far lower),
/// so 4242424 can never collide with a real pid and the demo's output is
/// unambiguous proof of injection.
const FAKE_PID: i64 = 4_242_424;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("demo-getpid") => demo_getpid(),
        Some("run") => run_command(&args[1..]),
        _ => {
            print_usage();
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(code) => code,
        Err(err) => {
            eprintln!("microvisor: error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    eprintln!(
        "microvisor — a learning-oriented gVisor reimplementation in Rust (Stage 0)\n\
         \n\
         USAGE:\n\
         \x20   microvisor demo-getpid           run the Stage 0 milestone demo\n\
         \x20   microvisor run -- <cmd> [args]   spawn <cmd> under a trivial seccomp filter"
    );
}

/// The Stage 0 milestone: a child's `getpid()` returns a value the
/// supervisor invented, delivered through a `seccomp-notify` response.
fn demo_getpid() -> io::Result<ExitCode> {
    println!("stage-0 milestone demo: faking getpid() via seccomp-notify");
    println!("filter: trap getpid (x86_64 nr {SYS_GETPID_X86_64}), allow everything else");
    println!();

    let notify = seccomp::install_user_notif_filter(&[SYS_GETPID_X86_64])?;

    // FROM HERE ON this process is subject to its own filter. The parent
    // path below therefore sticks to syscalls that cannot trigger getpid
    // (poll/ioctl/waitpid/write/_exit): calling getpid here would deadlock —
    // we would block inside the kernel waiting for a supervisor that is us.
    // gVisor's Sentry applies the same discipline: it installs seccomp rules
    // on *itself* forbidding the very syscalls it virtualizes for others.

    // SAFETY: fork in a single-threaded process. The child path below calls
    // only async-signal-safe functions plus one heap allocation; with no
    // other threads, no lock can be held by a vanished thread at fork time.
    let child = unsafe { libc::fork() };
    if child < 0 {
        return Err(io::Error::last_os_error());
    }

    if child == 0 {
        // ------------------------------ child ------------------------------
        // Drop our inherited copy of the notification fd. A sandboxed
        // process holding it could read — and answer — its own trapped
        // syscalls, defeating supervision. (Later stages pass fds between
        // processes explicitly over SCM_RIGHTS; closing is enough for now.)
        // SAFETY: the fd is valid and owned by this process too (fork
        // duplicated the descriptor table); the parent's copy is unaffected.
        unsafe {
            libc::close(notify.raw());
        }

        // gettid is NOT in the filter, so this returns the real pid (a
        // process's main thread has tid == pid). We print it so the demo
        // output shows real and fake side by side.
        // SAFETY: gettid takes no arguments and cannot fail.
        let real = unsafe { libc::syscall(libc::SYS_gettid) };

        // getpid IS trapped: this call blocks inside the kernel until the
        // supervisor answers with SECCOMP_IOCTL_NOTIF_SEND. We go through
        // syscall(2) instead of libc's getpid() so no libc-level caching can
        // sit between us and the kernel ABI we are demonstrating.
        // SAFETY: getpid takes no arguments and cannot fail.
        let faked = unsafe { libc::syscall(libc::SYS_getpid) };

        // The child is single-threaded, so this allocation is safe (see the
        // fork SAFETY note above); raw write is used because stdio's buffer
        // would be lost in _exit below.
        let msg = format!(
            "child:      gettid() = {real} (not filtered: real kernel value)\n\
             child:      getpid() = {faked} (filtered: value injected by supervisor)\n"
        );
        // SAFETY: `msg` is valid for `msg.len()` bytes; fd 1 is the inherited
        // stdout. _exit terminates without running libc/std cleanup, which is
        // both safe here and good practice in a fork child.
        unsafe {
            libc::write(libc::STDOUT_FILENO, msg.as_ptr().cast(), msg.len());
            libc::_exit(0);
        }
    }

    // ------------------------------ parent ------------------------------
    println!("supervisor: filter installed, child pid {child} spawned");
    let mut sup =
        supervisor::Supervisor::new(notify, child, supervisor::GetpidPolicy::Fake(FAKE_PID));
    let status = sup.run()?;

    println!("supervisor: child exited ({status:?})");
    println!();
    println!("milestone: the child's getpid() returned {FAKE_PID}, a value the kernel never");
    println!("chose — the supervisor intercepted the syscall and wrote the result.");
    Ok(ExitCode::SUCCESS)
}

/// Spawn an arbitrary command under the trivial Stage 0 filter, answering
/// `getpid` transparently (with the caller's real pid) so behavior is
/// unchanged. Exercises the same supervision path as the demo, but with an
/// `execve(2)` in between — which also proves filters survive exec.
fn run_command(args: &[String]) -> io::Result<ExitCode> {
    // Accept an optional `--` separator: `microvisor run -- /bin/echo hi`.
    let cmd = if args.first().map(String::as_str) == Some("--") {
        &args[1..]
    } else {
        args
    };
    let Some(program) = cmd.first() else {
        print_usage();
        return Ok(ExitCode::from(2));
    };

    let notify = seccomp::install_user_notif_filter(&[SYS_GETPID_X86_64])?;

    // SAFETY: same single-threaded fork discipline as in `demo_getpid`; the
    // child path below allocates (Vec/CString/format!) while no other
    // threads exist, then execs or _exits.
    let child = unsafe { libc::fork() };
    if child < 0 {
        return Err(io::Error::last_os_error());
    }

    if child == 0 {
        // See `demo_getpid` for why the sandboxed side must not keep the
        // notification fd.
        // SAFETY: valid fd owned by this process (inherited across fork).
        unsafe {
            libc::close(notify.raw());
        }

        // Build a null-terminated argv for execvp. execve preserves the
        // seccomp filter, so the new program image is born supervised.
        let cstrings: Vec<CString> = cmd
            .iter()
            .map(|a| CString::new(a.as_str()).expect("argument contains interior NUL"))
            .collect();
        let mut argv: Vec<*const libc::c_char> =
            cstrings.iter().map(|c| c.as_ptr()).collect();
        argv.push(std::ptr::null());

        // SAFETY: `argv` is null-terminated and every pointer is valid for
        // the duration of the call. On success execvp never returns; on
        // failure it returns -1 and we fall through to the error path.
        unsafe {
            libc::execvp(argv[0], argv.as_ptr());
        }
        let err = io::Error::last_os_error();
        let msg = format!("microvisor: failed to exec {program}: {err}\n");
        // SAFETY: `msg` is valid for `msg.len()` bytes; fd 2 is stderr.
        // 127 is the shell convention for "command could not be executed".
        unsafe {
            libc::write(libc::STDERR_FILENO, msg.as_ptr().cast(), msg.len());
            libc::_exit(127);
        }
    }

    let mut sup =
        supervisor::Supervisor::new(notify, child, supervisor::GetpidPolicy::Transparent);
    let status = sup.run()?;
    Ok(exit_code_of(&status))
}

/// Translate a child's exit status into our own exit code, following shell
/// conventions: the child's code if it exited normally, 128 + signal if it
/// was killed by a signal.
fn exit_code_of(status: &std::process::ExitStatus) -> ExitCode {
    use std::os::unix::process::ExitStatusExt;
    if let Some(code) = status.code() {
        // WEXITSTATUS is already masked to 0..=255 by the kernel.
        ExitCode::from(code as u8)
    } else if let Some(sig) = status.signal() {
        ExitCode::from((128 + sig) as u8)
    } else {
        // Stopped/continued states cannot occur: we never wait with WUNTRACED.
        ExitCode::FAILURE
    }
}
