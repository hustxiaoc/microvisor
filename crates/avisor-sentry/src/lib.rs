//! Avisor's Sentry: the user-space kernel.
//!
//! Stage 1 turned the Stage 0 single-syscall demo into a minimal kernel for
//! static binaries; Stage 6 extends it to dynamic x86_64 programs:
//!
//! - [`seccomp`] — the interception layer: a trap-all filter with a tiny
//!   allow-list, plus the notification-channel wrappers (unchanged in spirit
//!   from Stage 0). Mirrors gVisor's platform layer.
//! - [`loader`] — parses an ELF and its optional `PT_INTERP`, then *in the
//!   child process* maps their segments, builds the initial stack
//!   (`argv`/`envp`/`auxv`), and jumps to the selected entry point. Mirrors
//!   `pkg/sentry/loader`.
//! - [`mem`] — the toy virtual-memory allocator: a free-list over a
//!   pre-mapped arena, plus a program-break tracker. A first sketch of
//!   gVisor's `pkg/sentry/mm`.
//! - [`handlers`] — the syscall dispatch table and Stage 1's handlers.
//!   Mirrors `pkg/sentry/syscalls/linux`.
//! - [`supervisor`] — spawns the sandboxed child, receives the notification
//!   fd over a Unix socket, and runs a worker pool answering notifications.
//!   Mirrors the Sentry's kernel/dispatch loop.
//!
//! Architecture in one paragraph: the CLI process reads the ELF and optional
//! interpreter, forks, and the child loads them into its own address space,
//! installs the trap-all filter, publishes its notification-fd number through
//! a shared page, and jumps to the selected entry point. The parent duplicates
//! the notification fd with `pidfd_getfd(2)` and runs the worker pool that
//! answers every syscall the loaded program makes.

pub mod child_mem;
pub mod container;
pub mod dentry;
pub mod exec;
pub mod fs;
pub mod fsops;
pub mod handlers;
pub mod ioctl;
pub mod lifecycle;
pub mod loader;
pub mod managed;
pub mod mem;
pub mod misc;
pub mod p9client;
pub mod pidns;
pub mod pollables;
pub mod process;
pub mod procfs;
pub mod reactor;
pub mod seccomp;
pub mod shared;
pub mod signal;
pub mod sock;
pub mod supervisor;
pub mod task;
pub mod time;
pub mod tmpfs;
pub mod vdso;
pub mod vfs;

/// Trace logging. Enabled when `RUST_LOG` contains `trace` or `debug`
/// (matching the README's `RUST_LOG=avisor=trace` invocation), or when a
/// trace file is installed with [`set_trace_file`] (the CLI's `--trace-log`).
/// Kept dependency-free on purpose: `OnceLock`s and `eprintln!`/`write_all`
/// are all a learning project needs, and the call sites stay visible.
#[macro_export]
macro_rules! trace {
    // No trailing semicolon: some call sites use `trace!` in expression
    // position (e.g. `.inspect_err(|err| trace!(...))`), and `trace_write`
    // returns `()`, which is what those closures must yield.
    ($($arg:tt)*) => {
        $crate::trace_write(format_args!($($arg)*))
    };
}

/// Optional file destination for trace lines, installed at startup via
/// `--trace-log`. A `Mutex` serializes the worker pool's concurrent writers;
/// the file is opened `O_APPEND` so the Gofer process (forked after
/// installation, writing through its own handle from `avisor-gofer`)
/// never overwrites Sentry lines — every write lands at the then-current end
/// of file, which the kernel guarantees is atomic with respect to the write.
static TRACE_FILE: std::sync::OnceLock<std::sync::Mutex<std::fs::File>> =
    std::sync::OnceLock::new();

/// Route trace output to `path` (created if missing, truncated if present).
///
/// Installing a file turns tracing ON regardless of `RUST_LOG`: lines that
/// would have gone to stderr go to the file instead, keeping the sandbox's
/// terminal output clean. Also installs the Gofer's log file — the Gofer is a
/// separate crate (and, at runtime, a separate process) and the CLI depends
/// only on the Sentry, so one flag captures both sides of the 9P protocol.
///
/// Must be called before `supervisor::spawn`: the Gofer process is forked
/// there and inherits the installed handle.
pub fn set_trace_file(path: &std::path::Path) -> std::io::Result<()> {
    // Truncate once up front so each run starts a fresh log, then hold an
    // append handle: O_APPEND (not O_TRUNC|O_APPEND on one handle, which
    // clippy rightly flags as confused) is what makes concurrent
    // Sentry/Gofer writes land at EOF.
    std::fs::File::create(path)?;
    let file = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
    TRACE_FILE
        .set(std::sync::Mutex::new(file))
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::AlreadyExists, "trace file already installed"))?;
    avisor_gofer::set_log_file(path)
}

/// Emit one trace line: to the installed trace file if there is one,
/// otherwise to stderr when `RUST_LOG` enables tracing. Called by the
/// [`trace!`] macro; hidden because the exported macro must reach it from
/// downstream crates.
#[doc(hidden)]
pub fn trace_write(args: std::fmt::Arguments<'_>) {
    if let Some(sink) = TRACE_FILE.get() {
        use std::io::Write;
        // A poisoned mutex still holds the file; keep logging rather than
        // drop lines because another thread panicked mid-write.
        let mut guard = sink.lock().unwrap_or_else(|e| e.into_inner());
        // Format first, then one `write_all`: with O_APPEND a single small
        // write lands atomically at EOF, so concurrent lines never interleave.
        let line = format!("[avisor] {args}\n");
        let _ = guard.write_all(line.as_bytes());
    } else if trace_enabled() {
        eprintln!("[avisor] {args}");
    }
}

/// Evaluate once, cache forever: is stderr tracing on?
pub fn trace_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var("RUST_LOG")
            .map(|v| v.contains("trace") || v.contains("debug"))
            .unwrap_or(false)
    })
}
