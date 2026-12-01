//! `microvisor` command-line interface.
//!
//! Subcommands:
//!
//! * `run <binary> [args…]` — Stage 1: load a static x86_64 ELF into a
//!   sandboxed child and supervise every syscall it makes (see
//!   `docs/LEARNING_PLAN.md`, Stage 1). The process exit code is the
//!   sandbox's exit code.
//! * `demo-getpid` — the Stage 0 milestone, kept as a regression demo: a
//!   child's `getpid` returns a supervisor-invented value
//!   (`docs/stages/stage-0-foundations.md`).
//!
//! The CLI itself is a thin shell: all mechanism lives in
//! `microvisor-sentry`, all ABI vocabulary in `microvisor-abi`.

use std::io;
use std::process::ExitCode;

use microvisor_sentry::supervisor;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("run") => run_command(&args[1..]),
        Some("demo-getpid") => supervisor::demo_getpid().map(|()| ExitCode::SUCCESS),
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
        "microvisor — a learning-oriented gVisor reimplementation in Rust\n\
         \n\
         USAGE:\n\
         \x20   microvisor run [--root DIR] <binary> [args...]\n\
         \x20                                   run a static x86_64 binary in the sandbox,\n\
         \x20                                   with DIR as its file-system root (default: /)\n\
         \x20   microvisor demo-getpid          run the Stage 0 milestone demo\n\
         \n\
         ENVIRONMENT:\n\
         \x20   RUST_LOG=trace                  log every intercepted syscall"
    );
}

/// `microvisor run [--root DIR] <binary> [args...]`: spawn the sandbox,
/// supervise it to completion, and propagate its exit status.
fn run_command(args: &[String]) -> io::Result<ExitCode> {
    // Accept an optional `--` separator: `microvisor run -- /bin/hello a b`.
    let args = if args.first().map(String::as_str) == Some("--") {
        &args[1..]
    } else {
        args
    };

    // Parse the optional `--root DIR` (the sandbox's file-system root).
    let (root, cmd) = match args.first().map(String::as_str) {
        Some("--root") => {
            let Some(dir) = args.get(1) else {
                print_usage();
                return Ok(ExitCode::from(2));
            };
            (std::path::PathBuf::from(dir), &args[2..])
        }
        _ => (std::path::PathBuf::from("/"), args),
    };
    let Some(program) = cmd.first() else {
        print_usage();
        return Ok(ExitCode::from(2));
    };

    // The sandbox inherits our environment: predictable for a learning tool,
    // and harmless because the sandbox cannot exec or affect the host.
    let envp: Vec<String> = std::env::vars().map(|(k, v)| format!("{k}={v}")).collect();

    let sandbox = supervisor::spawn(program, cmd, &envp, &root)?;
    let status = sandbox.run()?;
    Ok(exit_code_of(&status))
}

/// Translate the sandbox's exit status into our own exit code, following
/// shell conventions: its code if it exited, 128 + signal if a signal
/// killed it (e.g. a segfaulting sandbox yields 139, as a shell would).
fn exit_code_of(status: &std::process::ExitStatus) -> ExitCode {
    use std::os::unix::process::ExitStatusExt;
    if let Some(code) = status.code() {
        ExitCode::from(code as u8)
    } else if let Some(sig) = status.signal() {
        ExitCode::from((128 + sig) as u8)
    } else {
        // Stopped/continued states cannot occur: we never wait with WUNTRACED.
        ExitCode::FAILURE
    }
}
