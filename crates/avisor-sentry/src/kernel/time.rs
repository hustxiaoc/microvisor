//! Virtual clocks and randomness (Stage 5): `clock_gettime`, `clock_getres`,
//! `time`, `gettimeofday`, `nanosleep`, `clock_nanosleep`, interval timers,
//! and `getrandom`.
//!
//! **Native mechanism.** Linux keeps per-clock timekeeping (CLOCK_REALTIME is
//! the wall clock, NTP-disciplined; CLOCK_MONOTONIC counts up from an
//! unspecified boot point and never jumps) and vends it to userspace through
//! the vDSO so reads cost no syscall. Sleeping threads park on hrtimers and
//! are woken by signal delivery with `-EINTR` and the unelapsed remainder.
//! Randomness comes from a per-boot CSPRNG whose seed is re-collected from
//! IRQ timing; every process shares one pool.
//!
//! **gVisor's approach.** The Sentry owns all clocks
//! ([`pkg/sentry/time`](https://github.com/google/gvisor/tree/master/pkg/sentry/time)):
//! it reads a host clock, warps it into the sandbox's own epoch (so guest
//! CLOCK_MONOTONIC starts at sandbox boot, not host boot), interpolates
//! between ticks for sub-tick reads, and *emulates the vDSO* so guest reads
//! still avoid syscalls. Randomness is served from the Sentry's own PRNG,
//! never forwarded to the host pool per call.
//!
//! **Our approach.** We have no vDSO (the loader provides no
//! `AT_SYSINFO_EHDR`), so every guest clock read is already a trapped syscall
//! that we answer from [`Clocks`] — one snapshot of the host clocks taken at
//! sandbox spawn. CLOCK_REALTIME passes the wall clock through;
//! CLOCK_MONOTONIC, CLOCK_MONOTONIC_RAW, and CLOCK_BOOTTIME are *rebased to
//! sandbox uptime* using separate host epochs (monotonic by construction,
//! while RAW retains Linux's no-NTP-adjustment semantics); CPU
//! clocks are read from `/proc/<pid>/stat`, so they measure the sandboxed
//! process itself rather than the Sentry. `nanosleep`/`clock_nanosleep` are
//! virtualized too: the handler records a deadline, then the pending-syscall
//! reactor polls the task's pending-signal set and completes the retained
//! seccomp notification. A caught signal interrupts the sleep with `EINTR`
//! and a filled `rem`, without occupying a syscall worker. `getrandom` is
//! served from a
//! per-sandbox xoshiro256** generator seeded once from the host `getrandom` at
//! spawn; `GRND_RANDOM` is answered from the same pool (documented
//! divergence: Linux draws from a separate `/dev/random` pool), and
//! `GRND_INSECURE` is accepted for glibc ≥ 2.36.

use avisor_abi::errno;
use avisor_abi::signal::{SIGALRM, sigaddset};

use crate::child_mem;
use crate::handlers::Kernel;
use crate::reactor::PendingSyscall;
use crate::seccomp::Response;
use crate::task::{PosixTimer, Task};

/// Linux clock ids (`time.h`), limited to the ones we virtualize.
const CLOCK_REALTIME: i32 = 0;
const CLOCK_MONOTONIC: i32 = 1;
const CLOCK_PROCESS_CPUTIME_ID: i32 = 2;
const CLOCK_THREAD_CPUTIME_ID: i32 = 3;
/// Raw hardware-derived monotonic time, unaffected by NTP frequency slewing.
const CLOCK_MONOTONIC_RAW: i32 = 4;
/// Rebased like MONOTONIC; suspend time is not accounted (toy scope).
const CLOCK_BOOTTIME: i32 = 7;
/// Coarse (jiffies-resolution) variants. We serve them at full resolution —
/// a documented divergence: the kernel trades accuracy for speed, and both
/// our vDSO and the trapped path are already cheap.
const CLOCK_REALTIME_COARSE: i32 = 5;
const CLOCK_MONOTONIC_COARSE: i32 = 6;
/// `CLOCK_REALTIME_ALARM`/`CLOCK_BOOTTIME_ALARM` need `CAP_WAKE_ALARM` on
/// Linux; the sandbox never holds it, so we answer `EPERM` like the kernel.
const CLOCK_REALTIME_ALARM: i32 = 8;
const CLOCK_BOOTTIME_ALARM: i32 = 9;
/// `GRND_NONBLOCK | GRND_RANDOM | GRND_INSECURE` — anything else is EINVAL.
const GRND_ALLOWED: u32 = 0b111;
/// The wall-clock process timer selected by `setitimer(2)`.
const ITIMER_REAL: i32 = 0;
/// Arm against an absolute clock value instead of a relative duration.
const TIMER_ABSTIME: i32 = 1;
/// POSIX notification modes accepted by the Linux timer API.
const SIGEV_SIGNAL: i32 = 0;
const SIGEV_NONE: i32 = 1;
/// Linux extension used by glibc to implement `SIGEV_THREAD` in userspace.
const SIGEV_THREAD_ID: i32 = 4;

/// A point in time as (seconds, nanoseconds), both signed so subtraction can
/// go negative before clamping.
#[derive(Clone, Copy, Debug, Default)]
pub struct Timespec {
    /// Whole seconds.
    pub sec: i64,
    /// Nanoseconds, `0..1_000_000_000` whenever read from the host.
    pub nsec: i64,
}

impl Timespec {
    /// Total nanoseconds; i128 so a far-future deadline minus a past time
    /// cannot overflow.
    fn total_ns(&self) -> i128 {
        self.sec as i128 * 1_000_000_000 + self.nsec as i128
    }

    /// From total nanoseconds, clamped to non-negative.
    fn from_total_ns(ns: i128) -> Self {
        let ns = ns.max(0);
        Self {
            sec: (ns / 1_000_000_000) as i64,
            nsec: (ns % 1_000_000_000) as i64,
        }
    }

    /// Valid timespec: nanoseconds within `[0, 1e9)`.
    fn valid(&self) -> bool {
        (0..1_000_000_000).contains(&self.nsec)
    }
}

/// Read one host clock; `None` if the kernel refuses the clock id (used for
/// validation — virtual reads only ever ask for clocks the host has).
fn host_clock(clk: libc::clockid_t) -> Option<Timespec> {
    let mut ts = std::mem::MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: `ts` is valid writable memory; clock_gettime only fills it.
    let rc = unsafe { libc::clock_gettime(clk, ts.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    // SAFETY: on success the kernel initialized `ts`.
    let ts = unsafe { ts.assume_init() };
    Some(Timespec {
        sec: ts.tv_sec,
        nsec: ts.tv_nsec,
    })
}

/// Host clock read that cannot fail for a clock we know exists; zero on the
/// practically-impossible failure path keeps `read()` total.
fn host_or_zero(clk: libc::clockid_t) -> Timespec {
    host_clock(clk).unwrap_or_default()
}

/// Nanoseconds on the host MONOTONIC clock, if the host answers.
pub fn host_monotonic_ns() -> Option<u64> {
    host_clock(libc::CLOCK_MONOTONIC).map(|t| t.total_ns() as u64)
}

/// Nanoseconds on an arbitrary host clock, if the host answers.
pub fn host_clock_ns(clk: libc::clockid_t) -> Option<u64> {
    host_clock(clk).map(|t| t.total_ns() as u64)
}

/// Nanoseconds on the host REALTIME (wall) clock, if the host answers.
pub fn host_realtime_ns() -> Option<u64> {
    host_clock(libc::CLOCK_REALTIME).map(|t| t.total_ns() as u64)
}

/// The sandbox-wide boot instant on the host MONOTONIC clock (Stage 18):
/// one `OnceLock` shared by the trapped clock path AND every vDSO image
/// (the spawn plan and each exec plan calibrate against it), so a program
/// mixing vDSO and syscall clock reads can never see time go backwards.
pub fn boot_monotonic() -> i128 {
    static BOOT: std::sync::OnceLock<i128> = std::sync::OnceLock::new();
    *BOOT.get_or_init(|| {
        host_clock(libc::CLOCK_MONOTONIC)
            .expect("CLOCK_MONOTONIC")
            .total_ns()
    })
}

/// The boot instant on CLOCK_MONOTONIC_RAW (its own NTP-free domain; see
/// [`Clocks::raw_epoch`]). Shared with the vDSO like [`boot_monotonic`].
pub fn boot_monotonic_raw() -> i128 {
    static BOOT: std::sync::OnceLock<i128> = std::sync::OnceLock::new();
    *BOOT.get_or_init(|| {
        host_clock(libc::CLOCK_MONOTONIC_RAW)
            .expect("CLOCK_MONOTONIC_RAW")
            .total_ns()
    })
}

/// The boot instant on CLOCK_BOOTTIME. Shared with the vDSO.
pub fn boot_boottime() -> i128 {
    static BOOT: std::sync::OnceLock<i128> = std::sync::OnceLock::new();
    *BOOT.get_or_init(|| {
        host_clock(libc::CLOCK_BOOTTIME)
            .expect("CLOCK_BOOTTIME")
            .total_ns()
    })
}

/// The sandbox's clock epoch: one snapshot of the host clocks at spawn,
/// against which virtual clocks are rebased. Only the uptime-family clocks
/// need an epoch; CLOCK_REALTIME passes the wall clock through untouched,
/// so there is nothing to store for it.
#[derive(Clone)]
pub struct Clocks {
    /// Host CLOCK_MONOTONIC when the sandbox spawned; guest MONOTONIC is
    /// host-monotonic minus this, so the guest sees its own uptime.
    /// Stage 18: the shared [`boot_monotonic`] instant, so the vDSO agrees.
    mono_epoch: i128,
    /// Host CLOCK_MONOTONIC_RAW when the sandbox spawned. RAW must have its
    /// own epoch because Linux does not apply MONOTONIC's NTP adjustments to
    /// it; subtracting the MONOTONIC epoch would mix distinct clock domains.
    raw_epoch: i128,
    /// Host CLOCK_BOOTTIME when the sandbox spawned.
    boot_epoch: i128,
}

impl Clocks {
    /// Snapshot the host anchor clocks. Panics if the host lacks
    /// CLOCK_BOOTTIME (2.6.39+; our floor is 5.9, so this cannot happen).
    pub fn snapshot() -> Self {
        Self {
            mono_epoch: boot_monotonic(),
            raw_epoch: boot_monotonic_raw(),
            boot_epoch: boot_boottime(),
        }
    }

    /// Virtual uptime clock (rebased MONOTONIC), in nanoseconds.
    pub fn uptime_ns(&self) -> i128 {
        host_or_zero(libc::CLOCK_MONOTONIC).total_ns() - self.mono_epoch
    }

    /// Is this clock id one we serve (used by `clock_getres` validation)?
    fn supported(clk: i32) -> bool {
        matches!(
            clk,
            CLOCK_REALTIME
                | CLOCK_MONOTONIC
                | CLOCK_PROCESS_CPUTIME_ID
                | CLOCK_THREAD_CPUTIME_ID
                | CLOCK_MONOTONIC_RAW
                | CLOCK_REALTIME_COARSE
                | CLOCK_MONOTONIC_COARSE
                | CLOCK_BOOTTIME
        )
    }

    /// Resolve a guest clock id to a virtual reading.
    ///
    /// CPU clocks are not epoch-based: they read `/proc/<pid>/stat` (fields
    /// 14+15, user+system ticks) so they measure the sandboxed task's real
    /// CPU consumption — the Sentry's own CPU time must never leak into a
    /// guest clock.
    ///
    /// # Errors
    /// `EINVAL` for unknown ids, `EPERM` for the alarm clocks.
    pub fn read(&self, clk: i32, tgid: i32, tid: i32) -> Result<Timespec, i32> {
        match clk {
            CLOCK_REALTIME | CLOCK_REALTIME_COARSE => Ok(host_or_zero(libc::CLOCK_REALTIME)),
            CLOCK_MONOTONIC | CLOCK_MONOTONIC_COARSE => Ok(Timespec::from_total_ns(self.uptime_ns())),
            CLOCK_MONOTONIC_RAW => Ok(Timespec::from_total_ns(
                host_or_zero(libc::CLOCK_MONOTONIC_RAW).total_ns() - self.raw_epoch,
            )),
            CLOCK_BOOTTIME => Ok(Timespec::from_total_ns(
                host_or_zero(libc::CLOCK_BOOTTIME).total_ns() - self.boot_epoch,
            )),
            CLOCK_PROCESS_CPUTIME_ID => proc_cpu_time(tgid),
            CLOCK_THREAD_CPUTIME_ID => proc_cpu_time(tid),
            CLOCK_REALTIME_ALARM | CLOCK_BOOTTIME_ALARM => Err(errno::EPERM),
            _ => Err(errno::EINVAL),
        }
    }
}

/// CPU time of one host task as a CLOCK_*CPUTIME reading: sum of utime+stime
/// from `/proc/<pid>/stat`, converted from clock ticks to nanoseconds.
///
/// # Errors
/// `ESRCH` if the task is gone; an unparsable stat maps to `EINVAL` (cannot
/// happen for a live sandbox task).
fn proc_cpu_time(pid: i32) -> Result<Timespec, i32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .map_err(|e| crate::handlers::errno_of(&e))?;
    // comm is parenthesized and may contain spaces/parens: cut at the LAST
    // ')', the fields we need (14, 15) live safely behind it.
    let after = stat.rsplit(')').next().ok_or(errno::EINVAL)?;
    let fields: Vec<&str> = after.split_whitespace().collect();
    // Field 1 of `after` is state (field 3 overall); utime/stime are fields
    // 14/15 overall → offsets 11/12 in this slice.
    let ticks: i64 = fields
        .get(11)
        .and_then(|s| s.parse::<i64>().ok())
        .zip(fields.get(12).and_then(|s| s.parse::<i64>().ok()))
        .map(|(u, s)| u + s)
        .ok_or(errno::EINVAL)?;
    // _SC_CLK_TCK is 100 on every Linux we target, but ask anyway.
    // SAFETY: sysconf cannot fail meaningfully here; a -1 with errno
    // unchanged means "unknown", which we treat as 100.
    let hertz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    let hertz = if hertz > 0 { hertz } else { 100 };
    let ns = ticks as i128 * 1_000_000_000 / hertz as i128;
    Ok(Timespec::from_total_ns(ns))
}

/// Per-sandbox PRNG state: xoshiro256** (small, fast, good statistical
/// quality; *not* a CSPRNG-grade construction — fine here because this
/// project is explicitly not a security boundary).
pub struct Rng {
    /// Four 64-bit state words.
    state: [u64; 4],
}

impl Rng {
    /// Seed a new generator from the host `getrandom(2)`. The sandbox's
    /// entire randomness supply is this one 32-byte draw, made by the
    /// (unfiltered) Sentry at startup — the sandboxed tree never touches the
    /// host pool again.
    pub fn seeded_from_host() -> Self {
        let mut seed = [0u8; 32];
        // SAFETY: `seed` is 32 writable bytes; getrandom fills at most 32.
        let n = unsafe { libc::getrandom(seed.as_mut_ptr().cast(), 32, 0) };
        if n != 32 {
            // Practically unreachable; fall back to whatever entropy the
            // epoch snapshot plus our pid provides, split-mixed into shape.
            let a = Clocks::snapshot().mono_epoch as u64 ^ (std::process::id() as u64) << 32;
            for (i, chunk) in seed.chunks_mut(8).enumerate() {
                let mut z = a.wrapping_add((i as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                chunk.copy_from_slice(&z.to_le_bytes());
            }
        }
        let mut state = [0u64; 4];
        for (i, chunk) in seed.chunks(8).enumerate() {
            state[i] = u64::from_le_bytes(chunk.try_into().unwrap());
        }
        Self { state }
    }

    /// One 64-bit draw (xoshiro256** scramble output).
    fn next_u64(&mut self) -> u64 {
        let [s0, s1, s2, s3] = self.state;
        let result = s1.wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = s1 << 17;
        self.state = [
            s0 ^ s3,
            s1 ^ s2,
            s2 ^ t,
            s3.rotate_left(45) ^ t ^ s1 ^ s2 ^ s2,
        ];
        result
    }

    /// Fill `buf` with little-endian draws.
    pub fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let draw = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&draw[..chunk.len()]);
        }
    }
}

/// Read a `struct timespec` (two i64s) from the child's memory.
///
/// # Errors
/// `EFAULT` on unmapped memory.
fn read_timespec(t: &Task, ptr: u64) -> Result<Timespec, i32> {
    if ptr == 0 {
        return Err(errno::EFAULT);
    }
    let raw =
        child_mem::read(t.mem_pid(), ptr, 16).map_err(|e| crate::handlers::errno_of(&e))?;
    let i64_at = |i: usize| i64::from_le_bytes(raw[i * 8..i * 8 + 8].try_into().unwrap());
    Ok(Timespec {
        sec: i64_at(0),
        nsec: i64_at(1),
    })
}

/// Write a `struct timespec` into the child's memory (a `rem` output).
fn write_timespec(t: &Task, ptr: u64, ts: &Timespec) -> Result<(), i32> {
    let mut raw = [0u8; 16];
    raw[..8].copy_from_slice(&ts.sec.to_le_bytes());
    raw[8..].copy_from_slice(&ts.nsec.to_le_bytes());
    child_mem::write(t.mem_pid(), ptr, &raw).map_err(|e| crate::handlers::errno_of(&e))
}

/// Read x86-64 `struct itimerspec`: interval followed by current value.
fn read_itimerspec(t: &Task, ptr: u64) -> Result<(Timespec, Timespec), i32> {
    if ptr == 0 {
        return Err(errno::EFAULT);
    }
    let raw = child_mem::read(t.mem_pid(), ptr, 32)
        .map_err(|error| crate::handlers::errno_of(&error))?;
    let field = |offset: usize| {
        i64::from_le_bytes(raw[offset..offset + 8].try_into().expect("itimerspec field"))
    };
    Ok((
        Timespec {
            sec: field(0),
            nsec: field(8),
        },
        Timespec {
            sec: field(16),
            nsec: field(24),
        },
    ))
}

/// Write x86-64 `struct itimerspec`: interval followed by current value.
fn write_itimerspec(
    t: &Task,
    ptr: u64,
    interval: Timespec,
    value: Timespec,
) -> Result<(), i32> {
    let mut raw = [0u8; 32];
    raw[0..8].copy_from_slice(&interval.sec.to_le_bytes());
    raw[8..16].copy_from_slice(&interval.nsec.to_le_bytes());
    raw[16..24].copy_from_slice(&value.sec.to_le_bytes());
    raw[24..32].copy_from_slice(&value.nsec.to_le_bytes());
    child_mem::write(t.mem_pid(), ptr, &raw).map_err(|error| crate::handlers::errno_of(&error))
}

/// Current nanoseconds in a clock accepted by POSIX timers.
fn posix_clock_now(k: &Kernel, t: &Task, clock_id: i32) -> Result<i128, i32> {
    match clock_id {
        CLOCK_REALTIME | CLOCK_MONOTONIC => k
            .clocks
            .read(clock_id, t.real_tgid, t.real_tid)
            .map(|value| value.total_ns()),
        _ => Err(errno::EINVAL),
    }
}

/// Snapshot a POSIX timer as interval and remaining time.
fn current_posix_timer(k: &Kernel, t: &Task, timer: &PosixTimer) -> (Timespec, Timespec) {
    let now = posix_clock_now(k, t, timer.clock_id).unwrap_or(0);
    let remaining = timer.deadline_ns.map(|deadline| deadline - now).unwrap_or(0);
    (
        Timespec::from_total_ns(timer.interval_ns),
        Timespec::from_total_ns(remaining),
    )
}

/// `timer_create(clockid, sevp, timerid)` — create a virtual POSIX timer.
///
/// A null `sevp` follows Linux's default of `SIGEV_SIGNAL` with `SIGALRM`.
/// `SIGEV_THREAD_ID` accepts a virtual tid because host tids are never
/// exposed inside the sandbox. Native `SIGEV_THREAD` is a libc facility and
/// reaches this syscall already translated to `SIGEV_THREAD_ID`.
pub fn sys_timer_create(k: &Kernel, t: &Task, clock_id: u64, sevp: u64, timerid: u64) -> Response {
    let clock_id = clock_id as i32;
    if posix_clock_now(k, t, clock_id).is_err() {
        return Response::ReturnErrno(errno::EINVAL);
    }
    if timerid == 0 {
        return Response::ReturnErrno(errno::EFAULT);
    }

    let (signal, target_virtual_tid, signal_value) = if sevp == 0 {
        (Some(SIGALRM), None, 0)
    } else {
        // x86-64 sigevent is 64 bytes: sigval at 0, signo at 8, notify at
        // 12, and the Linux thread id union member at 16.
        let raw = match child_mem::read(t.mem_pid(), sevp, 64) {
            Ok(raw) => raw,
            Err(error) => return Response::ReturnErrno(crate::handlers::errno_of(&error)),
        };
        let i32_at = |offset: usize| {
            i32::from_le_bytes(raw[offset..offset + 4].try_into().expect("sigevent field"))
        };
        let signal_value = u64::from_le_bytes(raw[0..8].try_into().expect("sigev_value"));
        let signo = i32_at(8);
        match i32_at(12) {
            SIGEV_NONE => (None, None, signal_value),
            SIGEV_SIGNAL if (1..avisor_abi::signal::NSIG as i32).contains(&signo) => {
                (Some(signo), None, signal_value)
            }
            SIGEV_THREAD_ID if (1..avisor_abi::signal::NSIG as i32).contains(&signo) => {
                let requested_tid = i32_at(16);
                // Native clone still returns a host tid before Avisor sees
                // the child's first trapped syscall. glibc retains that
                // value in its pthread descriptor and later places it in
                // SIGEV_THREAD_ID. Accept either namespace at this boundary,
                // then store the canonical virtual tid internally.
                let target = k
                    .tasks
                    .lock()
                    .unwrap()
                    .all_tasks()
                    .into_iter()
                    .find(|task| {
                        task.real_tgid == t.real_tgid
                            && (task.virtual_tid == requested_tid || task.real_tid == requested_tid)
                    });
                let Some(target) = target else {
                    return Response::ReturnErrno(errno::EINVAL);
                };
                (Some(signo), Some(target.virtual_tid), signal_value)
            }
            _ => return Response::ReturnErrno(errno::EINVAL),
        }
    };

    let mut signals = t.proc_.signals.lock().unwrap();
    let Some(timer_id) = (signals.next_posix_timer_id..i32::MAX)
        .find(|candidate| !signals.posix_timers.contains_key(candidate))
    else {
        return Response::ReturnErrno(errno::EAGAIN);
    };
    let bytes = timer_id.to_le_bytes();
    if let Err(error) = child_mem::write(t.mem_pid(), timerid, &bytes) {
        return Response::ReturnErrno(crate::handlers::errno_of(&error));
    }
    signals.next_posix_timer_id = timer_id.saturating_add(1);
    signals.posix_timers.insert(
        timer_id,
        PosixTimer {
            clock_id,
            signal,
            target_virtual_tid,
            signal_value,
            deadline_ns: None,
            interval_ns: 0,
            overrun: 0,
        },
    );
    Response::ReturnValue(0)
}

/// `timer_settime(timerid, flags, new, old)` — arm or disarm a POSIX timer.
///
/// Relative arms use the timer's selected clock; `TIMER_ABSTIME` stores the
/// supplied absolute clock value. A zero `it_value` disarms the timer.
pub fn sys_timer_settime(
    k: &Kernel,
    t: &Task,
    timer_id: u64,
    flags: u64,
    new: u64,
    old: u64,
) -> Response {
    if flags as i32 & !TIMER_ABSTIME != 0 {
        return Response::ReturnErrno(errno::EINVAL);
    }
    let (interval, value) = match read_itimerspec(t, new) {
        Ok(values) if values.0.valid() && values.1.valid() => values,
        Ok(_) => return Response::ReturnErrno(errno::EINVAL),
        Err(error) => return Response::ReturnErrno(error),
    };
    let mut signals = t.proc_.signals.lock().unwrap();
    let Some(timer) = signals.posix_timers.get_mut(&(timer_id as i32)) else {
        return Response::ReturnErrno(errno::EINVAL);
    };
    if old != 0 {
        let (old_interval, old_value) = current_posix_timer(k, t, timer);
        if let Err(error) = write_itimerspec(t, old, old_interval, old_value) {
            return Response::ReturnErrno(error);
        }
    }
    let now = match posix_clock_now(k, t, timer.clock_id) {
        Ok(now) => now,
        Err(error) => return Response::ReturnErrno(error),
    };
    timer.interval_ns = interval.total_ns();
    timer.deadline_ns = if value.total_ns() == 0 {
        None
    } else if flags as i32 & TIMER_ABSTIME != 0 {
        Some(value.total_ns())
    } else {
        Some(now + value.total_ns())
    };
    timer.overrun = 0;
    drop(signals);
    k.wake_reactor();
    Response::ReturnValue(0)
}

/// `timer_gettime(timerid, current)` — return interval and remaining time.
pub fn sys_timer_gettime(k: &Kernel, t: &Task, timer_id: u64, current: u64) -> Response {
    let signals = t.proc_.signals.lock().unwrap();
    let Some(timer) = signals.posix_timers.get(&(timer_id as i32)) else {
        return Response::ReturnErrno(errno::EINVAL);
    };
    let (interval, value) = current_posix_timer(k, t, timer);
    match write_itimerspec(t, current, interval, value) {
        Ok(()) => Response::ReturnValue(0),
        Err(error) => Response::ReturnErrno(error),
    }
}

/// `timer_getoverrun(timerid)` — return the last coalesced expiration count.
///
/// Avisor's signal set coalesces standard and real-time signals alike, so
/// this count records periods skipped by the reactor between observations.
pub fn sys_timer_getoverrun(t: &Task, timer_id: u64) -> Response {
    let signals = t.proc_.signals.lock().unwrap();
    match signals.posix_timers.get(&(timer_id as i32)) {
        Some(timer) => Response::ReturnValue(i64::from(timer.overrun)),
        None => Response::ReturnErrno(errno::EINVAL),
    }
}

/// `timer_delete(timerid)` — disarm and remove a process-owned POSIX timer.
pub fn sys_timer_delete(k: &Kernel, t: &Task, timer_id: u64) -> Response {
    let removed = t
        .proc_
        .signals
        .lock()
        .unwrap()
        .posix_timers
        .remove(&(timer_id as i32));
    if removed.is_none() {
        return Response::ReturnErrno(errno::EINVAL);
    }
    k.wake_reactor();
    Response::ReturnValue(0)
}

/// One Linux `struct timeval`, used by `struct itimerval`.
#[derive(Clone, Copy, Debug, Default)]
struct Timeval {
    sec: i64,
    usec: i64,
}

impl Timeval {
    /// Validate the Linux timeval range accepted by `setitimer(2)`.
    fn valid(self) -> bool {
        self.sec >= 0 && (0..1_000_000).contains(&self.usec)
    }

    /// Convert a validated timeval into nanoseconds.
    fn total_ns(self) -> i128 {
        self.sec as i128 * 1_000_000_000 + self.usec as i128 * 1_000
    }

    /// Convert a non-negative duration to a timeval, rounding up to one
    /// microsecond so an armed timer is never reported as disarmed early.
    fn from_ns_ceil(ns: i128) -> Self {
        let micros = (ns.max(0) + 999) / 1_000;
        Self {
            sec: (micros / 1_000_000) as i64,
            usec: (micros % 1_000_000) as i64,
        }
    }
}

/// Read x86-64 `struct itimerval`: interval timeval followed by value.
fn read_itimerval(t: &Task, ptr: u64) -> Result<(Timeval, Timeval), i32> {
    if ptr == 0 {
        return Err(errno::EFAULT);
    }
    let raw = child_mem::read(t.mem_pid(), ptr, 32)
        .map_err(|error| crate::handlers::errno_of(&error))?;
    let field = |offset: usize| {
        i64::from_le_bytes(raw[offset..offset + 8].try_into().expect("itimerval field"))
    };
    Ok((
        Timeval {
            sec: field(0),
            usec: field(8),
        },
        Timeval {
            sec: field(16),
            usec: field(24),
        },
    ))
}

/// Write x86-64 `struct itimerval` to guest memory.
fn write_itimerval(
    t: &Task,
    ptr: u64,
    interval: Timeval,
    value: Timeval,
) -> Result<(), i32> {
    let mut raw = [0u8; 32];
    raw[0..8].copy_from_slice(&interval.sec.to_le_bytes());
    raw[8..16].copy_from_slice(&interval.usec.to_le_bytes());
    raw[16..24].copy_from_slice(&value.sec.to_le_bytes());
    raw[24..32].copy_from_slice(&value.usec.to_le_bytes());
    child_mem::write(t.mem_pid(), ptr, &raw).map_err(|error| crate::handlers::errno_of(&error))
}

/// Snapshot the currently programmed `ITIMER_REAL` values.
fn current_real_timer(k: &Kernel, t: &Task) -> (Timeval, Timeval) {
    let signals = t.proc_.signals.lock().unwrap();
    let remaining = signals
        .real_timer_deadline_ns
        .map(|deadline| deadline - k.clocks.uptime_ns())
        .unwrap_or(0);
    (
        Timeval::from_ns_ceil(signals.real_timer_interval_ns),
        Timeval::from_ns_ceil(remaining),
    )
}

/// `getitimer(ITIMER_REAL, current)` — report the process wall-clock timer.
///
/// CPU-time timers are deliberately rejected with `EINVAL` until Avisor has
/// a scheduler-accounting source that can drive them without host leakage.
pub fn sys_getitimer(k: &Kernel, t: &Task, which: u64, current: u64) -> Response {
    if which as i32 != ITIMER_REAL {
        return Response::ReturnErrno(errno::EINVAL);
    }
    let (interval, value) = current_real_timer(k, t);
    match write_itimerval(t, current, interval, value) {
        Ok(()) => Response::ReturnValue(0),
        Err(error) => Response::ReturnErrno(error),
    }
}

/// `setitimer(ITIMER_REAL, new, old)` — arm, reload, or disarm `SIGALRM`.
///
/// The deadline uses sandbox monotonic uptime even though Linux calls this a
/// "real" timer: relative wall-clock intervals must not jump when realtime is
/// adjusted. A zero `it_value` disarms the timer; a nonzero `it_interval`
/// reloads it after each expiry.
pub fn sys_setitimer(k: &Kernel, t: &Task, which: u64, new: u64, old: u64) -> Response {
    if which as i32 != ITIMER_REAL {
        return Response::ReturnErrno(errno::EINVAL);
    }
    let (interval, value) = match read_itimerval(t, new) {
        Ok(values) if values.0.valid() && values.1.valid() => values,
        Ok(_) => return Response::ReturnErrno(errno::EINVAL),
        Err(error) => return Response::ReturnErrno(error),
    };
    if old != 0 {
        let (old_interval, old_value) = current_real_timer(k, t);
        if let Err(error) = write_itimerval(t, old, old_interval, old_value) {
            return Response::ReturnErrno(error);
        }
    }
    let now = k.clocks.uptime_ns();
    let mut signals = t.proc_.signals.lock().unwrap();
    signals.real_timer_interval_ns = interval.total_ns();
    signals.real_timer_deadline_ns = (value.total_ns() != 0).then(|| now + value.total_ns());
    Response::ReturnValue(0)
}

/// Expire all due `ITIMER_REAL` timers and enqueue process-directed SIGALRM.
///
/// The pending-syscall reactor calls this after an event or nearest-deadline
/// wake. One process can have many tracked threads, so thread-group IDs
/// prevent a shared timer from being advanced more than once.
pub fn expire_real_timers(k: &Kernel) {
    let tasks = {
        let table = k.tasks.lock().unwrap();
        table
            .tids()
            .into_iter()
            .filter_map(|tid| table.get(tid))
            .collect::<Vec<_>>()
    };
    let now = k.clocks.uptime_ns();
    let mut seen = std::collections::BTreeSet::new();
    for task in tasks {
        if !seen.insert(task.real_tgid) {
            continue;
        }
        let mut signals = task.proc_.signals.lock().unwrap();
        let Some(deadline) = signals.real_timer_deadline_ns else {
            continue;
        };
        if deadline > now {
            continue;
        }
        signals.pending = sigaddset(signals.pending, SIGALRM);
        signals.real_timer_deadline_ns = if signals.real_timer_interval_ns == 0 {
            None
        } else {
            // Advance from the previous deadline, skipping missed periods.
            let periods = (now - deadline) / signals.real_timer_interval_ns + 1;
            Some(deadline + periods * signals.real_timer_interval_ns)
        };
        crate::trace!("ITIMER_REAL expired for tgid {}; SIGALRM pending", task.real_tgid);
    }
}

/// Expire due POSIX timers and enqueue their virtual signal notifications.
///
/// This runs in the same event-driven reactor sweep as `ITIMER_REAL`. The
/// timer table is process-owned, so one representative task per shared
/// process advances it. Periodic timers skip elapsed periods in one step and
/// expose the skipped count through `timer_getoverrun(2)`.
pub fn expire_posix_timers(k: &Kernel) {
    let tasks = k.tasks.lock().unwrap().all_tasks();
    let mut seen = std::collections::BTreeSet::new();
    for task in tasks.iter().cloned() {
        let process_key = std::sync::Arc::as_ptr(&task.proc_) as usize;
        if !seen.insert(process_key) {
            continue;
        }
        let mut signals = task.proc_.signals.lock().unwrap();
        let timer_ids = signals.posix_timers.keys().copied().collect::<Vec<_>>();
        for timer_id in timer_ids {
            let Some(timer) = signals.posix_timers.get(&timer_id) else {
                continue;
            };
            let now = match posix_clock_now(k, &task, timer.clock_id) {
                Ok(now) => now,
                Err(_) => continue,
            };
            let Some(deadline) = timer.deadline_ns else {
                continue;
            };
            if deadline > now {
                continue;
            }

            let (signal, target_virtual_tid, signal_value, next_deadline, overrun) = {
                let timer = signals.posix_timers.get(&timer_id).expect("timer still exists");
                let periods = if timer.interval_ns == 0 {
                    1
                } else {
                    (now - deadline) / timer.interval_ns + 1
                };
                (
                    timer.signal,
                    timer.target_virtual_tid,
                    timer.signal_value,
                    (timer.interval_ns != 0).then(|| deadline + periods * timer.interval_ns),
                    periods.saturating_sub(1).min(i32::MAX as i128) as i32,
                )
            };
            if let Some(timer) = signals.posix_timers.get_mut(&timer_id) {
                timer.deadline_ns = next_deadline;
                timer.overrun = overrun;
            }
            if let Some(signo) = signal {
                if let Some(virtual_tid) = target_virtual_tid {
                    if let Some(target) = tasks.iter().find(|candidate| {
                            candidate.real_tgid == task.real_tgid
                                && candidate.virtual_tid == virtual_tid
                        })
                    {
                        signals.add_pending(target.real_tid, signo, true);
                        signals.pending_timer_info.insert(
                            (target.real_tid, signo),
                            timer_siginfo(signo, timer_id, overrun, signal_value),
                        );
                    }
                } else {
                    signals.add_pending(task.real_tid, signo, false);
                    signals.pending_timer_info.insert(
                        (0, signo),
                        timer_siginfo(signo, timer_id, overrun, signal_value),
                    );
                }
            }
            crate::trace!(
                "POSIX timer {timer_id} expired for tgid {}; signal {:?} pending",
                task.real_tgid,
                signal
            );
        }
    }
}

/// Build the x86-64 `siginfo_t` payload produced by a POSIX timer.
///
/// `SI_TIMER` stores timer id and overrun at union offsets 16 and 20, then
/// the caller-provided `sigval` at offset 24. Keeping this as explicit bytes
/// avoids giving Rust a misleading typed view of Linux's variant union.
fn timer_siginfo(signo: i32, timer_id: i32, overrun: i32, value: u64) -> [u8; 128] {
    const SI_TIMER: i32 = -2;
    let mut info = [0u8; 128];
    info[0..4].copy_from_slice(&signo.to_le_bytes());
    info[8..12].copy_from_slice(&SI_TIMER.to_le_bytes());
    info[16..20].copy_from_slice(&timer_id.to_le_bytes());
    info[20..24].copy_from_slice(&overrun.to_le_bytes());
    info[24..32].copy_from_slice(&value.to_le_bytes());
    info
}

/// `clock_gettime(clk, ts)` — answer from the virtual clocks.
pub fn sys_clock_gettime(k: &Kernel, t: &Task, clk: u64, ts: u64) -> Response {
    match k.clocks.read(clk as i32, t.real_tgid, t.real_tid) {
        Ok(value) => match write_timespec(t, ts, &value) {
            Ok(()) => Response::ReturnValue(0),
            Err(e) => Response::ReturnErrno(e),
        },
        Err(e) => Response::ReturnErrno(e),
    }
}

/// `clock_getres(clk, res)` — we claim nanosecond resolution on every served
/// clock, like the kernel's hrtimer-backed reports.
pub fn sys_clock_getres(t: &Task, clk: u64, res: u64) -> Response {
    // Alarm clocks are recognized but refused, exactly like the kernel.
    if matches!(clk as i32, CLOCK_REALTIME_ALARM | CLOCK_BOOTTIME_ALARM) {
        return Response::ReturnErrno(errno::EPERM);
    }
    if !Clocks::supported(clk as i32) {
        return Response::ReturnErrno(errno::EINVAL);
    }
    if res == 0 {
        return Response::ReturnValue(0);
    }
    match write_timespec(t, res, &Timespec { sec: 0, nsec: 1 }) {
        Ok(()) => Response::ReturnValue(0),
        Err(e) => Response::ReturnErrno(e),
    }
}

/// `time(tloc)` — realtime seconds; stored through the pointer when given.
pub fn sys_time(k: &Kernel, t: &Task, tloc: u64) -> Response {
    let now = match k.clocks.read(CLOCK_REALTIME, t.real_tgid, t.real_tid) {
        Ok(v) => v,
        Err(e) => return Response::ReturnErrno(e),
    };
    if tloc != 0 {
        let rc = child_mem::write(t.mem_pid(), tloc, &now.sec.to_le_bytes())
            .map_err(|e| crate::handlers::errno_of(&e));
        if let Err(e) = rc {
            return Response::ReturnErrno(e);
        }
    }
    Response::ReturnValue(now.sec)
}

/// `gettimeofday(tv, tz)` — realtime with microsecond truncation; `tz` is
/// obsolete and ignored (Linux returns 0 and touches nothing).
pub fn sys_gettimeofday(k: &Kernel, t: &Task, tv: u64, _tz: u64) -> Response {
    let now = match k.clocks.read(CLOCK_REALTIME, t.real_tgid, t.real_tid) {
        Ok(v) => v,
        Err(e) => return Response::ReturnErrno(e),
    };
    if tv != 0 {
        let mut raw = [0u8; 16];
        raw[..8].copy_from_slice(&now.sec.to_le_bytes());
        raw[8..].copy_from_slice(&(now.nsec / 1000).to_le_bytes());
        let rc = child_mem::write(t.mem_pid(), tv, &raw)
            .map_err(|e| crate::handlers::errno_of(&e));
        if let Err(e) = rc {
            return Response::ReturnErrno(e);
        }
    }
    Response::ReturnValue(0)
}

/// State retained by the pending-syscall reactor for one sleep.
///
/// The task keeps the virtual signal state and target address space alive;
/// `deadline` is in the sandbox uptime domain, and `rem_ptr` is written only
/// for an interrupted relative sleep, matching `nanosleep(2)`.
pub struct PendingSleep {
    task: std::sync::Arc<Task>,
    clocks: Clocks,
    deadline: i128,
    rem_ptr: u64,
}

impl PendingSleep {
    /// Return the real task ID used by reactor cancellation on reap.
    pub fn tid(&self) -> i32 {
        self.task.real_tid
    }

    /// Convert the sandbox-uptime deadline to the host monotonic instant
    /// used by Tokio's one-shot reactor timer.
    pub(crate) fn deadline_instant(&self) -> Option<std::time::Instant> {
        let remaining = (self.deadline - self.clocks.uptime_ns()).max(0);
        let nanos = remaining.min(u64::MAX as i128) as u64;
        std::time::Instant::now().checked_add(std::time::Duration::from_nanos(nanos))
    }

    /// Check the deadline and virtual-signal interruption condition.
    ///
    /// `None` keeps the seccomp notification parked. `Some` is already
    /// wrapped by the normal signal-delivery path and must be sent exactly
    /// once by the reactor. Async since Stage 21 because delivery acquires
    /// the shared staging gate.
    pub async fn poll(&self) -> Option<Response> {
        let response = if crate::signal::deliverable_pending(&self.task) {
            if self.rem_ptr != 0 {
                let rem = Timespec::from_total_ns(self.deadline - self.clocks.uptime_ns());
                if let Err(error) = write_timespec(&self.task, self.rem_ptr, &rem) {
                    return Some(crate::signal::deliver_on_answer(
                        &self.task,
                        Response::ReturnErrno(error),
                    ).await);
                }
            }
            Response::ReturnErrno(errno::EINTR)
        } else if self.deadline <= self.clocks.uptime_ns() {
            Response::ReturnValue(0)
        } else {
            return None;
        };
        Some(crate::signal::deliver_on_answer(&self.task, response).await)
    }
}

/// `clock_nanosleep(clk, flags, req, rem)` — the modern entry point.
///
/// Also backs `nanosleep(2)`: on x86_64 the kernel implements nr 230 as the
/// SAME four-argument entry (`clockid, flags, rqtp, rmtp` — see
/// `kernel/time/posix-timers.c`, kept for legacy `__ARCH_WANT_SYS_NANOSLEEP`),
/// and glibc ≥ 2.36 exploits that, issuing nr 230 with the clock_nanosleep
/// argument layout for relative sleeps. Dispatch both numbers here.
///
/// Supports relative sleeps on REALTIME/MONOTONIC/BOOTTIME and
/// `TIMER_ABSTIME` against REALTIME or MONOTONIC (BOOTTIME abstime is
/// folded into the uptime domain, matching how we rebase that clock).
///
/// Returns `Ok(Response)` for argument errors that can be answered
/// immediately, or `Err(PendingSyscall)` after successful validation so the
/// reactor owns the wait and final seccomp response.
pub fn sys_clock_nanosleep(
    k: &Kernel,
    t: std::sync::Arc<Task>,
    clk: u64,
    flags: u64,
    req: u64,
    rem: u64,
) -> Result<Response, PendingSyscall> {
    const TIMER_ABSTIME: u64 = 1;
    if flags & !TIMER_ABSTIME != 0 {
        return Ok(Response::ReturnErrno(errno::EINVAL));
    }
    let ts = match read_timespec(&t, req) {
        Ok(v) if v.valid() => v,
        Ok(_) => return Ok(Response::ReturnErrno(errno::EINVAL)),
        Err(e) => return Ok(Response::ReturnErrno(e)),
    };
    let now = k.clocks.uptime_ns();
    let abstime = flags & TIMER_ABSTIME != 0;
    let deadline = match (clk as i32, abstime) {
        // Absolute deadline already expressed in the uptime domain.
        (CLOCK_MONOTONIC | CLOCK_BOOTTIME, true) => ts.total_ns(),
        // Absolute realtime: convert through the realtime↔uptime offset.
        (CLOCK_REALTIME, true) => {
            let offset =
                now - host_or_zero(libc::CLOCK_REALTIME).total_ns();
            ts.total_ns() + offset
        }
        // Relative sleeps: duration added to the uptime deadline, whatever
        // clock was named (documented: a REALTIME-relative sleep cannot be
        // warped mid-sleep, so we serve it from the monotonic engine).
        (CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_BOOTTIME, false) => now + ts.total_ns(),
        (CLOCK_REALTIME_ALARM | CLOCK_BOOTTIME_ALARM, _) => {
            return Ok(Response::ReturnErrno(errno::EPERM))
        }
        _ => return Ok(Response::ReturnErrno(errno::EINVAL)),
    };
    Err(PendingSyscall::Sleep(PendingSleep {
        task: t,
        clocks: k.clocks.clone(),
        deadline,
        // Linux ignores `rem` for TIMER_ABSTIME sleeps.
        rem_ptr: if abstime { 0 } else { rem },
    }))
}

/// `getrandom(buf, len, flags)` — serve from the per-sandbox PRNG.
///
/// Blocking semantics: the generator is always seeded, so `GRND_NONBLOCK`
/// changes nothing (documented). One answer is capped at 8 MiB so a hostile
/// `len` cannot make the Sentry allocate unbounded memory.
pub fn sys_getrandom(k: &Kernel, t: &Task, buf: u64, len: u64, flags: u64) -> Response {
    if flags as u32 & !GRND_ALLOWED != 0 {
        return Response::ReturnErrno(errno::EINVAL);
    }
    if len == 0 {
        return Response::ReturnValue(0);
    }
    let mut data = vec![0u8; len.min(8 * 1024 * 1024) as usize];
    k.rng.lock().unwrap().fill(&mut data);
    match child_mem::write(t.mem_pid(), buf, &data) {
        Ok(()) => Response::ReturnValue(data.len() as i64),
        Err(e) => Response::ReturnErrno(crate::handlers::errno_of(&e)),
    }
}
