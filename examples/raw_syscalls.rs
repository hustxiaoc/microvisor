//! Stage 0, exercise 1: drive the Linux syscall ABI by hand.
//!
//! Before we can *intercept* syscalls we should be able to *make* one without
//! any help from libc, because the seccomp notification we will receive later
//! (`seccomp_data`) is described in exactly these terms: a syscall number and
//! six argument words.
//!
//! The x86_64 Linux syscall ABI:
//! - syscall number goes in `rax`;
//! - arguments go in `rdi, rsi, rdx, r10, r8, r9` — note `r10`, not `rcx`:
//!   the `syscall` instruction itself stores the return address in `rcx`
//!   (and flags in `r11`), so the kernel ABI had to move the fourth argument;
//! - the return value comes back in `rax`; values in `[-4095, -1]` are
//!   *negative errnos*, not results (this is how the kernel reports failure
//!   without a separate flag);
//! - `rcx` and `r11` are always clobbered.
//!
//! Run with:
//!
//! ```sh
//! cargo run --example raw_syscalls ; echo "exit code: $?"
//! ```

use std::arch::asm;

/// Syscall numbers used here (`asm/unistd_64.h`, x86_64).
const SYS_WRITE: u64 = 1;
const SYS_GETPID: u64 = 39;
const SYS_EXIT: u64 = 60;

/// A syscall number that has never been assigned, to demonstrate the error
/// convention.
const SYS_BOGUS: u64 = 9999;

/// Invoke a syscall with up to six arguments and return raw `rax`.
///
/// # Safety
/// The caller is responsible for the memory safety of the specific syscall
/// (e.g. that pointer arguments are valid for the kernel to read/write). This
/// wrapper only guarantees the ABI mechanics are correct.
unsafe fn syscall6(nr: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64) -> u64 {
    let ret: u64;
    // SAFETY: the block follows the x86_64 syscall ABI exactly:
    // - number in rax, args in rdi/rsi/rdx/r10/r8/r9 (r10 for arg 4 — rcx is
    //   unavailable because `syscall` overwrites it with the return rip);
    // - rcx and r11 declared clobbered so the compiler never keeps values in
    //   them across the instruction;
    // - `options(nostack)`: the kernel does not touch our userspace stack.
    //   We deliberately do NOT claim `nomem`: syscalls like write(2) read
    //   userspace memory, and the compiler must assume that.
    // (The explicit `unsafe` block is required by edition 2024: even inside
    // an `unsafe fn`, each unsafe operation needs its own audited block.)
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            in("r10") a4,
            in("r8") a5,
            in("r9") a6,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    ret
}

/// Decode the kernel's return convention: `rax` in `[-4095, -1]` means
/// "failed with errno `-rax`"; anything else is the syscall's result.
fn decode(ret: u64) -> Result<u64, i64> {
    let signed = ret as i64;
    if (-4095..0).contains(&signed) {
        Err(-signed)
    } else {
        Ok(ret)
    }
}

/// Print via a raw `write(2)` — no `println!`, no libc stdio, no wrapper.
fn raw_write_str(s: &str) {
    // SAFETY: `s.as_ptr()` is valid for `s.len()` bytes for the duration of
    // the call; fd 1 is stdout.
    let ret = unsafe { syscall6(SYS_WRITE, 1, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
    if decode(ret).is_err() {
        // If even write fails there is nothing sensible left to do.
        std::process::abort();
    }
}

fn main() {
    raw_write_str("raw: this line was printed by a hand-rolled write(2) — no libc wrapper\n");

    // SAFETY: getpid takes no arguments and cannot fail.
    let pid = unsafe { syscall6(SYS_GETPID, 0, 0, 0, 0, 0, 0) };
    raw_write_str(&format!(
        "raw: getpid() = {pid} (the real kernel value — compare with `echo $$`)\n"
    ));

    // Invoke a syscall number that does not exist to see the error
    // convention in action: the kernel returns -ENOSYS in rax.
    // SAFETY: an unassigned number touches no memory; it just fails.
    let bogus = unsafe { syscall6(SYS_BOGUS, 0, 0, 0, 0, 0, 0) };
    match decode(bogus) {
        Err(errno) => raw_write_str(&format!(
            "raw: bogus syscall {SYS_BOGUS} failed with errno {errno} (38 = ENOSYS), as expected\n"
        )),
        Ok(_) => raw_write_str("raw: bogus syscall unexpectedly succeeded?!\n"),
    }

    raw_write_str("raw: exiting with code 42 via a raw exit(2) — check $? in your shell\n");
    // SAFETY: terminates the calling process; never returns.
    unsafe {
        syscall6(SYS_EXIT, 42, 0, 0, 0, 0, 0);
    }
    unreachable!("exit(2) does not return");
}
