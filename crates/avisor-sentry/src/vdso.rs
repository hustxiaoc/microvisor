//! The vDSO blob and its calibration (Stage 18).
//!
//! The blob (`vdso/avisor_vdso.c`, compiled by `build.rs`) is embedded here;
//! [`crate::loader::plan`] maps it into every guest address space and
//! publishes it via `AT_SYSINFO_EHDR`, so glibc serves
//! `clock_gettime`/`gettimeofday`/`time`/`getcpu` from user space instead of
//! trapping into the Sentry — the same contract as the kernel's vDSO
//! (`man 7 vdso`). This module owns the two Sentry-side pieces:
//!
//! - **TSC calibration** ([`tsc_hz`]): measured once per process by
//!   sampling `rdtsc` against the host MONOTONIC clock, then reused by every
//!   plan (spawn and exec). Frequency is a machine constant; only the epoch
//!   instants are refreshed per plan.
//! - **The vvar image** ([`patch_vvar`]): the Sentry's analog of the
//!   kernel's vvar page. The writable PT_LOAD of the blob carries a
//!   magic-tagged template; the loader locates it by scanning for
//!   [`VVAR_MAGIC`] and rewrites the calibration fields.

use std::sync::OnceLock;

use avisor_abi::elf;

/// The embedded vDSO; empty when `build.rs` had no working C compiler (the
/// loader then skips the vDSO and clock reads keep trapping — the
/// pre-Stage-18 behavior).
static BLOB: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/avisor_vdso.so"));

/// Magic tagging the `avisor_vvar` struct inside the writable segment
/// ('AVISORVD'); must match the C source.
pub const VVAR_MAGIC: u64 = 0x4156_4953_4F52_5644;

/// The parsed vDSO image, once. `None` = no vDSO in this build.
pub fn image() -> Option<&'static elf::ElfImage<'static>> {
    static IMAGE: OnceLock<Option<elf::ElfImage<'static>>> = OnceLock::new();
    IMAGE
        .get_or_init(|| {
            if BLOB.is_empty() {
                return None;
            }
            match elf::parse(BLOB) {
                Ok(image) => Some(image),
                Err(e) => {
                    crate::trace!("vDSO blob failed to parse ({e}); disabled");
                    None
                }
            }
        })
        .as_ref()
}

/// Measured TSC frequency in Hz, once per process. `None` disables the vDSO
/// (a host without a usable TSC — not expected on our x86_64 floor).
///
/// The measurement samples `rdtsc` against the host MONOTONIC clock over
/// ~25 ms. 25 ms keeps the spawn cost negligible while bounding the
/// interpolation error to well under a microsecond per millisecond; TSC
/// drift afterwards is ppm-scale and documented in the stage notes (the
/// kernel recalibrates continuously; a learning sandbox re-derives nothing).
pub fn tsc_hz() -> Option<u64> {
    static HZ: OnceLock<Option<u64>> = OnceLock::new();
    *HZ.get_or_init(|| {
        let (t0, c0) = (crate::time::host_monotonic_ns()?, rdtsc());
        // Busy-wait is fine here: this runs once, pre-filter, at spawn (and
        // never again — the OnceLock caches it for exec plans too).
        while crate::time::host_monotonic_ns()? - t0 < 25_000_000 {
            std::hint::spin_loop();
        }
        let (t1, c1) = (crate::time::host_monotonic_ns()?, rdtsc());
        Some((c1 - c0).saturating_mul(1_000_000_000) / (t1 - t0))
    })
}

/// `rdtsc(2)` as a monotonic cycle counter. The x86_64 floor guarantees an
/// invariant TSC on every machine this project targets.
fn rdtsc() -> u64 {
    // SAFETY: rdtsc has no memory effects and exists on all x86_64 CPUs.
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// Write the calibration into a mapped-or-planned copy of the vvar template
/// at `bytes` (the writable segment's file image). Returns false when the
/// magic is absent (a corrupted or foreign blob — the caller disables the
/// vDSO rather than mapping an uncalibrated page).
///
/// `mult` follows the kernel's scheme: `ns = cycles * mult >> 32`.
/// The mono epoch is sandbox uptime (relative to
/// [`crate::time::boot_monotonic`]) so vDSO and trapped reads share one
/// epoch and can never disagree about the direction of time.
pub fn patch_vvar(bytes: &mut [u8], hz: u64) -> bool {
    let Some(off) = bytes
        .windows(8)
        .position(|w| u64::from_le_bytes(w.try_into().unwrap()) == VVAR_MAGIC)
    else {
        return false;
    };
    let now_mono = crate::time::host_monotonic_ns().unwrap_or(0);
    let now_wall = crate::time::host_realtime_ns().unwrap_or(0);
    let now_raw = crate::time::host_clock_ns(libc::CLOCK_MONOTONIC_RAW).unwrap_or(0);
    let now_boot = crate::time::host_clock_ns(libc::CLOCK_BOOTTIME).unwrap_or(0);
    let mono_uptime = (now_mono as i128 - crate::time::boot_monotonic()).max(0) as u64;
    let raw_uptime = (now_raw as i128 - crate::time::boot_monotonic_raw()).max(0) as u64;
    let boot_uptime = (now_boot as i128 - crate::time::boot_boottime()).max(0) as u64;
    let mult = ((1_000_000_000u128 << 32) / hz as u128) as u64;
    // Field layout must match struct avisor_vvar in vdso/avisor_vdso.c.
    let fields: [(usize, u64); 12] = [
        (8, 1),                                            // seq
        (16, mult),                                        // mult
        (24, rdtsc()),                                     // tsc_epoch
        (32, now_wall.div_euclid(1_000_000_000) as u64),   // wall_sec
        (40, now_wall.rem_euclid(1_000_000_000) as u64),   // wall_nsec
        (48, mono_uptime.div_euclid(1_000_000_000) as u64), // mono_sec
        (56, mono_uptime.rem_euclid(1_000_000_000) as u64), // mono_nsec
        (64, raw_uptime.div_euclid(1_000_000_000) as u64), // raw_sec
        (72, raw_uptime.rem_euclid(1_000_000_000) as u64), // raw_nsec
        (80, boot_uptime.div_euclid(1_000_000_000) as u64), // boot_sec
        (88, boot_uptime.rem_euclid(1_000_000_000) as u64), // boot_nsec
        (0, VVAR_MAGIC),                                   // magic (kept)
    ];
    for (rel, val) in fields {
        let at = off + rel;
        if at + 8 > bytes.len() {
            return false;
        }
        bytes[at..at + 8].copy_from_slice(&val.to_le_bytes());
    }
    true
}
