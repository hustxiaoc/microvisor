//! Linux signal ABI for x86_64 (`uapi/asm-generic/signal.h`,
//! `uapi/asm-generic/signal-defs.h`, `uapi/linux/signal.h`).
//!
//! Microvisor virtualizes the whole signal layer (Stage 4): sandboxed
//! programs register dispositions and masks through the trapped
//! `rt_sigaction`/`rt_sigprocmask` family, and the Sentry keeps the tables.
//! Only the definitions the Sentry actually dispatches on live here — gVisor
//! keeps the equivalent in
//! [`pkg/abi/linux`](https://github.com/google/gvisor/tree/master/pkg/abi/linux)
//! (`signal.go`).

/// Number of signals (signals are 1-based; valid range `1..NSIG`).
pub const NSIG: usize = 64;

// Signal numbers (`uapi/asm-generic/signal.h`). Only the ones Microvisor
// either delivers or needs to reason about are named; the set is easily
// extended as fixtures demand.
pub const SIGHUP: i32 = 1;
pub const SIGINT: i32 = 2;
pub const SIGQUIT: i32 = 3;
pub const SIGILL: i32 = 4;
pub const SIGTRAP: i32 = 5;
pub const SIGABRT: i32 = 6;
pub const SIGBUS: i32 = 7;
pub const SIGFPE: i32 = 8;
pub const SIGKILL: i32 = 9;
pub const SIGUSR1: i32 = 10;
pub const SIGSEGV: i32 = 11;
pub const SIGUSR2: i32 = 12;
pub const SIGPIPE: i32 = 13;
pub const SIGALRM: i32 = 14;
pub const SIGTERM: i32 = 15;
pub const SIGSTKFLT: i32 = 16;
pub const SIGCHLD: i32 = 17;
pub const SIGCONT: i32 = 18;
pub const SIGSTOP: i32 = 19;
pub const SIGTSTP: i32 = 20;
pub const SIGTTIN: i32 = 21;
pub const SIGTTOU: i32 = 22;
pub const SIGURG: i32 = 23;
pub const SIGXCPU: i32 = 24;
pub const SIGXFSZ: i32 = 25;
pub const SIGVTALRM: i32 = 26;
pub const SIGPROF: i32 = 27;
pub const SIGWINCH: i32 = 28;
pub const SIGIO: i32 = 29;
pub const SIGPWR: i32 = 30;
pub const SIGSYS: i32 = 31;
/// First realtime signal. glibc reserves the first two or three RT signals
/// for NPTL internals, which is why Microvisor's trampoline uses `SIGUSR2`
/// (a program-visible signal we fully emulate) instead of an RT signal.
pub const SIGRTMIN: i32 = 32;

/// `sa_flags` bits (`uapi/asm-generic/signal.h`). Only the ones the Sentry's
/// virtual `sigaction` stores or the trampoline consults.
pub const SA_NOCLDSTOP: u64 = 0x0000_0001;
pub const SA_NOCLDWAIT: u64 = 0x0000_0002;
pub const SA_SIGINFO: u64 = 0x0000_0004;
pub const SA_ONSTACK: u64 = 0x0800_0000;
pub const SA_RESTART: u64 = 0x1000_0000;
pub const SA_NODEFER: u64 = 0x4000_0000;
pub const SA_RESETHAND: u64 = 0x8000_0000;
/// x86_64 requires a restorer trampoline address in the sigaction; the flag
/// is implied by the ABI and set unconditionally by glibc.
pub const SA_RESTORER: u64 = 0x0400_0000;

/// Special `sa_handler` values (`uapi/asm-generic/signal-defs.h`).
pub const SIG_DFL: u64 = 0;
pub const SIG_IGN: u64 = 1;

/// The kernel x86_64 `struct sigaction` as passed to `rt_sigaction`:
/// `{ handler, flags, restorer, mask }` — 32 bytes, mask is one u64
/// (`_NSIG/8`). `sa_flags & SA_SIGINFO` reinterprets `handler` as the
/// three-argument form; the slot layout is identical.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct SigAction {
    /// Handler address, or `SIG_DFL`/`SIG_IGN`.
    pub handler: u64,
    /// `SA_*` bitmask.
    pub flags: u64,
    /// Restorer trampoline (`SA_RESTORER`, mandatory on x86_64).
    pub restorer: u64,
    /// Signal mask (64 bits, one per signal).
    pub mask: u64,
}

/// A 64-bit signal set as used by `rt_sigprocmask`/`rt_sigpending`/signalfd.
pub type SigSet = u64;

/// Test membership of `sig` (1-based) in a set.
pub const fn sigismember(set: SigSet, sig: i32) -> bool {
    sig >= 1 && sig < NSIG as i32 && set & (1u64 << (sig - 1)) != 0
}

/// Add `sig` to a set.
pub const fn sigaddset(set: SigSet, sig: i32) -> SigSet {
    if sig >= 1 && sig < NSIG as i32 {
        set | (1u64 << (sig - 1))
    } else {
        set
    }
}

/// Delete `sig` from a set.
pub const fn sigdelset(set: SigSet, sig: i32) -> SigSet {
    if sig >= 1 && sig < NSIG as i32 {
        set & !(1u64 << (sig - 1))
    } else {
        set
    }
}

/// `rt_sigprocmask` how-values.
pub const SIG_BLOCK: i32 = 0;
pub const SIG_UNBLOCK: i32 = 1;
pub const SIG_SETMASK: i32 = 2;

/// `siginfo` minimal layout — the Sentry synthesizes these for delivered
/// signals. Offsets per `uapi/asm-generic/siginfo.h`; the struct is
/// 128 bytes (`SI_MAX_SIZE`) on all architectures.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SigInfo {
    /// Signal number (`si_signo`).
    pub signo: i32,
    /// `si_errno` (kept 0 by Microvisor).
    pub _errno: i32,
    /// Origin code (`si_code`); `SI_USER` for kill/tgkill.
    pub code: i32,
    /// Native x86-64 aligns the payload union to an eight-byte boundary.
    pub _align: u32,
    /// Sending pid (`si_pid`).
    pub pid: i32,
    /// Realtime uid of the sender (`si_uid`).
    pub uid: u32,
    /// Padding to `SI_MAX_SIZE`.
    pub _pad: [u8; 104],
}

impl Default for SigInfo {
    fn default() -> Self {
        Self {
            signo: 0,
            _errno: 0,
            code: 0,
            _align: 0,
            pid: 0,
            uid: 0,
            _pad: [0; 104],
        }
    }
}

/// `SI_USER`: sent by kill/tgkill/sigqueue (as opposed to the kernel).
pub const SI_USER: i32 = 0;

impl SigInfo {
    /// A 128-byte `SI_USER` siginfo for `signo` from `sender` (real pid).
    pub fn user(signo: i32, sender: libc_pid, uid: u32) -> Self {
        Self {
            signo,
            code: SI_USER,
            pid: sender,
            uid,
            ..Default::default()
        }
    }
}

/// Placeholder alias so the struct above stays `no_std`-free without pulling
/// libc into the vocabulary crate; the Sentry passes real pids as i32.
#[allow(non_camel_case_types)]
type libc_pid = i32;
