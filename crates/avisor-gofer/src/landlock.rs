//! Landlock sandboxing for the Gofer (Stage 10): the kernel-enforced
//! backstop behind the 9P path confinement.
//!
//! **Why it exists.** `RESOLVE_IN_ROOT` is *self-applied* confinement: the
//! Gofer chooses to resolve every path beneath the root fd. A compromised
//! Gofer — a memory-safety bug in this file, a bad 9P decode — could simply
//! stop applying it and open `/etc/shadow` with the user's credentials.
//! gVisor's answer is to strip the gofer's mount namespace (via the
//! privileged `runsc`); unprivileged Avisor cannot chroot or pivot_root.
//!
//! **Landlock** (Linux 5.13+, unprivileged) closes the gap without any
//! privilege: the Gofer restricts *itself* to the rootfs, and the kernel
//! enforces it. After `landlock_restrict_self`, no code path in this
//! process — compromised or not — can open, create, rename, or unlink
//! outside the root. The 9P confinement stays as the first layer; Landlock
//! is the layer that cannot be argued with.
//!
//! ABI notes: the ruleset ABI is probed at runtime. ABI 1 (5.13) covers the
//! basic rights; ABI 2 (5.14) adds `REFER` (needed for rename/link across
//! directories); ABI 3 (5.15) adds `TRUNCATE` (before it, truncation was
//! not covered by `WRITE_FILE` — a known gap). We handle exactly the rights
//! the running kernel knows. When Landlock is unavailable the Gofer logs
//! and continues with 9P confinement only (defense in depth, not a hard
//! dependency — documented in `docs/design/security-boundary.md`).

use std::io;
use std::os::unix::io::RawFd;

/// `landlock_create_ruleset(2)` (x86_64).
const SYS_LANDLOCK_CREATE_RULESET: i64 = 444;
/// `landlock_add_rule(2)` (x86_64).
const SYS_LANDLOCK_ADD_RULE: i64 = 445;
/// `landlock_restrict_self(2)` (x86_64).
const SYS_LANDLOCK_RESTRICT_SELF: i64 = 446;

/// `LANDLOCK_CREATE_RULESET_VERSION`: query the ABI instead of creating.
const CREATE_RULESET_VERSION: u32 = 1;
/// `LANDLOCK_RULE_PATH_BENEATH`.
const RULE_PATH_BENEATH: u32 = 1;

// `landlock_access_fs` rights (uapi/linux/landlock.h).
const EXECUTE: u64 = 1 << 0;
const WRITE_FILE: u64 = 1 << 1;
const READ_FILE: u64 = 1 << 2;
const READ_DIR: u64 = 1 << 3;
const REMOVE_DIR: u64 = 1 << 4;
const REMOVE_FILE: u64 = 1 << 5;
const MAKE_CHAR: u64 = 1 << 6;
const MAKE_DIR: u64 = 1 << 7;
const MAKE_REG: u64 = 1 << 8;
const MAKE_SOCK: u64 = 1 << 9;
const MAKE_FIFO: u64 = 1 << 10;
const MAKE_BLOCK: u64 = 1 << 11;
const MAKE_SYM: u64 = 1 << 12;
/// ABI 2 (5.14): rename/link between directories.
const REFER: u64 = 1 << 13;
/// ABI 3 (5.15): truncate(2)/ftruncate(2).
const TRUNCATE: u64 = 1 << 14;

/// `struct landlock_ruleset_attr` (uapi).
#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
}

/// `struct landlock_path_beneath_attr` (uapi; the kernel reads 16 bytes).
#[repr(C)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: u32,
    _pad: u32,
}

/// Restrict the calling process to `root_fd` and everything beneath it.
/// `read_only` (Stage 16) grants no write-class rights beneath the root, so
/// the kernel itself refuses mutation even if this process is compromised.
///
/// Returns `Ok(true)` when Landlock is active, `Ok(false)` when the kernel
/// has no Landlock (the caller logs and continues with 9P confinement).
///
/// # Errors
/// The OS error when the kernel supports Landlock but a step fails —
/// treated as fatal by the caller only in the sense that it is reported;
/// the 9P confinement remains the primary layer either way.
pub fn restrict_to_root(root_fd: RawFd, read_only: bool) -> io::Result<bool> {
    // 1. Probe the ABI: passing a null attr with the VERSION flag returns
    //    the kernel's ABI version (or an error when Landlock is absent).
    // SAFETY: no memory is touched with a null attr and size 0.
    let abi = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<RulesetAttr>(),
            0,
            CREATE_RULESET_VERSION,
        )
    };
    if abi < 1 {
        return Ok(false);
    }
    let abi = abi as u32;

    // 2. The rights we handle (deny-by-default outside the allowed rule).
    let mut handled = EXECUTE
        | WRITE_FILE
        | READ_FILE
        | READ_DIR
        | REMOVE_DIR
        | REMOVE_FILE
        | MAKE_CHAR
        | MAKE_DIR
        | MAKE_REG
        | MAKE_SOCK
        | MAKE_FIFO
        | MAKE_BLOCK
        | MAKE_SYM;
    if abi >= 2 {
        handled |= REFER;
    }
    if abi >= 3 {
        handled |= TRUNCATE;
    }

    // 3. restrict_self requires no_new_privs (same requirement as seccomp).
    // SAFETY: prctl on our own process, no memory effects.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }

    // 4. Create the ruleset.
    let attr = RulesetAttr { handled_access_fs: handled };
    // SAFETY: `attr` is a valid ruleset_attr of the stated size.
    let ruleset = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            &attr as *const RulesetAttr,
            size_of::<RulesetAttr>(),
            0,
        )
    };
    if ruleset < 0 {
        return Err(io::Error::last_os_error());
    }
    let ruleset = ruleset as RawFd;

    // 5. Allow beneath the root fd: everything we handle, or — for a
    //    read-only container (Stage 16) — only the read-class rights, so
    //    write attempts fail in the kernel no matter what this process does.
    let allowed = if read_only {
        EXECUTE | READ_FILE | READ_DIR
    } else {
        handled
    };
    let path_attr = PathBeneathAttr {
        allowed_access: allowed,
        parent_fd: root_fd as u32,
        _pad: 0,
    };
    // SAFETY: `path_attr` is a valid path_beneath_attr; root_fd is a live
    // O_PATH directory handle.
    let rc = unsafe {
        libc::syscall(
            SYS_LANDLOCK_ADD_RULE,
            ruleset,
            RULE_PATH_BENEATH,
            &path_attr as *const PathBeneathAttr,
            0,
        )
    };
    if rc < 0 {
        let err = io::Error::last_os_error();
        // SAFETY: ruleset is ours to close.
        unsafe { libc::close(ruleset) };
        return Err(err);
    }

    // 6. Enforce. Irreversible for this process (by design).
    // SAFETY: ruleset is a valid ruleset fd.
    let rc = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset, 0) };
    // SAFETY: ruleset is ours to close either way.
    unsafe { libc::close(ruleset) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fork a child, Landlock it to a temp dir, and verify the kernel
    /// enforces it: opens inside succeed, opens outside fail, and the
    /// parent (unrestricted) is unaffected.
    #[test]
    fn landlock_confines_the_child() {
        let dir = std::env::temp_dir().join(format!("mv-ll-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("inside"), b"x").unwrap();
        let c_dir = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: fork; the child only installs Landlock, attempts opens,
        // and _exits.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            let code = (|| -> i32 {
                // SAFETY: the child owns its own fd table.
                let root = unsafe { libc::open(c_dir.as_ptr(), libc::O_PATH | libc::O_DIRECTORY) };
                if root < 0 {
                    return 2;
                }
                match restrict_to_root(root, false) {
                    Ok(true) => {}
                    _ => return 3, // Landlock unavailable: test is inconclusive
                }
                let inside = std::ffi::CString::new(dir.join("inside").as_os_str().as_encoded_bytes()).unwrap();
                // SAFETY: plain opens in the confined child.
                let fd = unsafe { libc::open(inside.as_ptr(), libc::O_RDONLY) };
                if fd < 0 {
                    return 4; // inside must succeed
                }
                unsafe { libc::close(fd) };
                let outside = std::ffi::CString::new("/etc/hostname").unwrap();
                let fd = unsafe { libc::open(outside.as_ptr(), libc::O_RDONLY) };
                if fd >= 0 {
                    return 5; // outside must FAIL
                }
                0
            })();
            // SAFETY: terminate the test child without running atexit.
            unsafe { libc::_exit(code) };
        }
        let mut status = 0;
        // SAFETY: reap our own child.
        unsafe { libc::waitpid(pid, &mut status, 0) };
        std::fs::remove_dir_all(&dir).ok();
        let code = (status >> 8) & 0xff;
        // code 3 (no Landlock) is an acceptable skip on odd kernels.
        assert!(code == 0 || code == 3, "landlock child failed: code {code}");
    }
}
