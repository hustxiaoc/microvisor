//! Linux pollable-fd ABI: `epoll`, `eventfd`, `timerfd`, `signalfd`, and
//! the `fcntl` command vocabulary (`uapi/linux/eventpoll.h`,
//! `uapi/linux/eventfd.h`, `uapi/linux/timerfd.h`, `uapi/linux/signalfd.h`,
//! `asm-generic/fcntl.h`, `uapi/asm-generic/fcntl.h`).
//!
//! Stage 4 turns the Sentry's fd table into a small hierarchy of pollable
//! object kinds; the readiness rules for each kind are implemented in
//! `microvisor-sentry::pollables`, while this module carries only the wire
//! constants and (de)serialization, mirroring gVisor's
//! [`pkg/abi/linux`](https://github.com/google/gvisor/tree/master/pkg/abi/linux)
//! eventfd/epoll files.

// ---------------------------------------------------------------------------
// epoll (`uapi/linux/eventpoll.h`)
// ---------------------------------------------------------------------------

/// Data available to read.
pub const EPOLLIN: u32 = 0x001;
/// Urgent data (ignored by Microvisor; defined for masks).
pub const EPOLLPRI: u32 = 0x002;
/// Writing will not block.
pub const EPOLLOUT: u32 = 0x004;
/// Error condition (always reported, whether requested or not).
pub const EPOLLERR: u32 = 0x008;
/// Hang-up (always reported).
pub const EPOLLHUP: u32 = 0x010;
/// Stream socket half-closed (reported with EPOLLIN or EPOLLOUT).
pub const EPOLLRDHUP: u32 = 0x2000;
/// Edge-triggered reporting.
pub const EPOLLET: u32 = 1 << 31;
/// One-shot: disabled after one report until re-armed by `EPOLL_CTL_MOD`.
pub const EPOLLONESHOT: u32 = 1 << 30;

/// `epoll_ctl` opcodes.
pub const EPOLL_CTL_ADD: i32 = 1;
pub const EPOLL_CTL_DEL: i32 = 2;
pub const EPOLL_CTL_MOD: i32 = 3;

/// `epoll_create1` flag: close-on-exec.
pub const EPOLL_CLOEXEC: i32 = 0o2000000;

/// `struct epoll_event` on x86_64: `{ u32 events; u64 data; }` packed to
/// 12 bytes. The padding word exists in the kernel struct but must not be
/// trusted on input.
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub struct EpollEvent {
    /// Event mask (`EPOLL*`).
    pub events: u32,
    /// Opaque user data echoed back by `epoll_wait`.
    pub data: u64,
}

impl EpollEvent {
    /// Parse one 12-byte record.
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < 12 {
            return None;
        }
        Some(Self {
            events: u32::from_le_bytes(b[0..4].try_into().ok()?),
            data: u64::from_le_bytes(b[4..12].try_into().ok()?),
        })
    }

    /// Serialize to the 12-byte wire form.
    pub fn to_bytes(self) -> [u8; 12] {
        let mut out = [0u8; 12];
        out[0..4].copy_from_slice(&self.events.to_le_bytes());
        out[4..12].copy_from_slice(&self.data.to_le_bytes());
        out
    }
}

// ---------------------------------------------------------------------------
// eventfd (`uapi/linux/eventfd.h`)
// ---------------------------------------------------------------------------

/// Semaphore read semantics: each read returns 1 while the counter is > 0.
pub const EFD_SEMAPHORE: i32 = 1;
/// Non-blocking reads/writes.
pub const EFD_NONBLOCK: i32 = 0o4000;
/// Close-on-exec.
pub const EFD_CLOEXEC: i32 = 0o2000000;

/// The eventfd counter's saturation value: writes that would overflow block
/// (or `EAGAIN` when non-blocking).
pub const EFD_COUNTER_MAX: u64 = u64::MAX - 1;

// ---------------------------------------------------------------------------
// timerfd (`uapi/linux/timerfd.h`)
// ---------------------------------------------------------------------------

/// `TFD_TIMER_ABSTIME`: the itimerspec is an absolute time.
pub const TFD_TIMER_ABSTIME: i32 = 1;
/// `TFD_TIMER_CANCEL_ON_SET`: not implemented (documented; ignored).
pub const TFD_TIMER_CANCEL_ON_SET: i32 = 2;
/// Non-blocking reads.
pub const TFD_NONBLOCK: i32 = 0o4000;
/// Close-on-exec.
pub const TFD_CLOEXEC: i32 = 0o2000000;

/// Clock ids accepted by `timerfd_create` (subset of `uapi/linux/time.h`).
pub const CLOCK_MONOTONIC: i32 = 1;
pub const CLOCK_REALTIME: i32 = 0;
pub const CLOCK_BOOTTIME: i32 = 7;
pub const CLOCK_REALTIME_ALARM: i32 = 8;
pub const CLOCK_BOOTTIME_ALARM: i32 = 9;

/// `struct itimerspec` = two `timespec`s (16 bytes each): interval, then
/// initial expiration.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Itimerspec {
    /// Reload interval (zero = one-shot).
    pub interval_sec: i64,
    pub interval_nsec: i64,
    /// First expiration, relative (or absolute with `TFD_TIMER_ABSTIME`).
    pub value_sec: i64,
    pub value_nsec: i64,
}

impl Itimerspec {
    /// Parse the 32-byte wire struct.
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < 32 {
            return None;
        }
        let word = |off: usize| -> Option<i64> {
            Some(i64::from_le_bytes(b[off..off + 8].try_into().ok()?))
        };
        Some(Self {
            interval_sec: word(0)?,
            interval_nsec: word(8)?,
            value_sec: word(16)?,
            value_nsec: word(24)?,
        })
    }
}

// ---------------------------------------------------------------------------
// signalfd (`uapi/linux/signalfd.h`)
// ---------------------------------------------------------------------------

/// Non-blocking reads.
pub const SFD_NONBLOCK: i32 = 0o4000;
/// Close-on-exec.
pub const SFD_CLOEXEC: i32 = 0o2000000;
/// `SFD_RAW` (direct 4-byte siginfo reads) — not implemented, refused.
pub const SFD_RAW: i32 = 4;

// ---------------------------------------------------------------------------
// fcntl (`asm-generic/fcntl.h`, x86_64 values)
// ---------------------------------------------------------------------------

/// Duplicate the fd.
pub const F_DUPFD: i32 = 0;
/// Get the descriptor flags (only FD_CLOEXEC exists).
pub const F_GETFD: i32 = 1;
/// Set the descriptor flags.
pub const F_SETFD: i32 = 2;
/// Get the open-file status flags (`O_*`).
pub const F_GETFL: i32 = 3;
/// Set the open-file status flags (only `O_APPEND`/`O_NONBLOCK` honored).
pub const F_SETFL: i32 = 4;
/// Get the first lock — Microvisor reports no locks (`ENOLCK` path).
pub const F_GETLK: i32 = 5;
pub const F_SETLK: i32 = 6;
pub const F_SETLKW: i32 = 7;
/// Like `F_DUPFD` but with close-on-exec set.
pub const F_DUPFD_CLOEXEC: i32 = 1030;

/// `FD_CLOEXEC` (`uapi/linux/fcntl.h`).
pub const FD_CLOEXEC: i32 = 1;

/// `O_NONBLOCK` (`asm-generic/fcntl.h`): shared by `open`, `socket`-family
/// type flags, and `F_SETFL`. The socket module already defines its own
/// copy; this is the generic open/fcntl one (same value).
pub const O_NONBLOCK: u32 = 0o4000;
/// `O_APPEND`: writes always go to the end of the file.
pub const O_APPEND: u32 = 0o2000;
/// `O_CLOEXEC` (`uapi/linux/fcntl.h`): close the fd across exec.
pub const O_CLOEXEC: u32 = 0o2000000;

// ---------------------------------------------------------------------------
// wait4 (`uapi/linux/wait.h`)
// ---------------------------------------------------------------------------

/// Return immediately if no child has exited.
pub const WNOHANG: i32 = 1;
/// Report stopped children too (job control).
pub const WUNTRACED: i32 = 2;
/// Report continued children.
pub const WCONTINUED: i32 = 8;
/// Don't free the exited child — allows multiple waiters to see the state.
pub const WNOWAIT: i32 = 0x1000000;
/// Wait for clone-children (not thread-group children).
pub const __WCLONE: i32 = 0x80000000u32 as i32;
/// Wait for all children including non-cloned thread-group members.
pub const __WALL: i32 = 0x40000000u32 as i32;
/// Wait only for thread-group members (default without `__WCLONE`/`__WALL`).
pub const __WNOTHREAD: i32 = 0x20000000;

// ---------------------------------------------------------------------------
// pipe (`uapi/linux/fcntl.h` / man pipe2)
// ---------------------------------------------------------------------------

/// `pipe2`: non-blocking ends.
pub const O_PIPE_NONBLOCK: u32 = O_NONBLOCK;
/// `pipe2`: close-on-exec ends.
pub const O_PIPE_CLOEXEC: u32 = O_CLOEXEC;
