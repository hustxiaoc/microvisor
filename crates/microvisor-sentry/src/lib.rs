//! Microvisor's Sentry: the user-space kernel.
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
pub mod dentry;
pub mod exec;
pub mod fs;
pub mod fsops;
pub mod handlers;
pub mod ioctl;
pub mod loader;
pub mod mem;
pub mod misc;
pub mod p9client;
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
pub mod vfs;

/// Trace logging, enabled when `RUST_LOG` contains `trace` or `debug`
/// (matching the README's `RUST_LOG=microvisor=trace` invocation). Kept
/// dependency-free on purpose: a `OnceLock<bool>` and `eprintln!` are all a
/// learning project needs, and the call sites stay visible.
#[macro_export]
macro_rules! trace {
    ($($arg:tt)*) => {
        if $crate::trace_enabled() {
            eprintln!("[microvisor] {}", format_args!($($arg)*));
        }
    };
}

/// Evaluate once, cache forever: is tracing on?
pub fn trace_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var("RUST_LOG")
            .map(|v| v.contains("trace") || v.contains("debug"))
            .unwrap_or(false)
    })
}
