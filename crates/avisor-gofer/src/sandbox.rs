//! Gofer confinement via user + mount namespaces (Stage 10): the rootless
//! pivot_root, for kernels without Landlock.
//!
//! **Why both this and Landlock.** Landlock ([`crate::landlock`]) is the
//! cleanest rootless confinement, but it is not compiled into every kernel
//! (the bsk 5.15 host this was developed on lacks it). Unprivileged user
//! namespaces are far more widely available, and they unlock the
//! bubblewrap-style confinement: a new user namespace grants the Gofer
//! `CAP_SYS_ADMIN` *inside that namespace only*, which is enough to build a
//! private mount namespace whose root is the sandbox rootfs — and then
//! `pivot_root` makes that the Gofer's whole world. The host filesystem is
//! unmounted from under it; no code in the Gofer can reach it afterwards.
//!
//! **The dance** (each step explained where it happens):
//! 1. `unshare(CLONE_NEWUSER)` — become root in a fresh user namespace
//!    (uid/gid mapped to the real ids; the kernel requires writing the maps
//!    before the capabilities take effect).
//! 2. `unshare(CLONE_NEWNS)` — a mount namespace owned by that user
//!    namespace, so our `CAP_SYS_ADMIN` applies to it.
//! 3. `mount(NULL, "/", MS_PRIVATE|MS_REC)` — stop mount propagation so
//!    nothing we do leaks back to the host's namespace.
//! 4. Bind-mount the rootfs onto itself — `pivot_root` requires the new
//!    root to be a mount point.
//! 5. `pivot_root(new, new/.mv-old)` + `umount2("/.mv-old", MNT_DETACH)` —
//!    the old root (the host fs) is detached; `/` is now the rootfs.
//!
//! After this, the 9P confinement (`RESOLVE_IN_ROOT`) runs *inside* a
//! kernel-enforced boundary: defense in depth, rootless.

use std::io;
use std::os::unix::io::RawFd;
use std::path::Path;

/// `mount(2)` propagation and bind flags.
const MS_PRIVATE: u64 = 1 << 18;
const MS_REC: u64 = 1 << 14;
const MS_BIND: u64 = 1 << 12;
/// `mount(2)` read-only and remount flags (Stage 16).
const MS_RDONLY: u64 = 1;
const MS_REMOUNT: u64 = 1 << 5;
/// `umount2` detach flag.
const MNT_DETACH: i32 = 2;

/// Write one id-map line to `/proc/self/<name>` (best-effort helper).
fn write_map(name: &str, line: &str) -> io::Result<()> {
    std::fs::write(format!("/proc/self/{name}"), line)
}

/// Confine the calling process to `root` via user+mount namespaces and
/// `pivot_root`. Returns the fd for the new root (`/`), for the 9P layer.
/// `read_only` (Stage 16) remounts the new root `MS_RDONLY` after the pivot,
/// so the kernel refuses writes even from this process.
///
/// # Errors
/// Any step of the namespace/mount dance failing; the caller falls back to
/// plain 9P confinement (documented).
pub fn pivot_into(root: &Path, read_only: bool) -> io::Result<RawFd> {
    use std::os::unix::ffi::OsStrExt;
    let root_c = std::ffi::CString::new(root.as_os_str().as_bytes())
        .map_err(|_| io::Error::other("root path contains NUL"))?;

    // Capture the real ids BEFORE unshare: inside the new user namespace
    // (until uid_map is written) getuid() reports the overflow uid 65534,
    // and mapping "0 65534 1" is exactly what the kernel refuses with EPERM.
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };

    // 1. New user namespace: we become root inside it, mapped to our real
    //    ids outside. The maps must be written before the capabilities are
    //    usable; setgroups=deny is required before gid_map.
    // SAFETY: unshare affects only the calling process.
    if unsafe { libc::unshare(libc::CLONE_NEWUSER) } != 0 {
        return Err(io::Error::last_os_error());
    }
    write_map("setgroups", "deny")?;
    write_map("uid_map", &format!("0 {uid} 1"))?;
    write_map("gid_map", &format!("0 {gid} 1"))?;

    // 2. New mount namespace owned by the user namespace.
    // SAFETY: as above.
    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
        return Err(io::Error::last_os_error());
    }

    // 3. Stop propagation: our mounts must not leak to the host namespace.
    // SAFETY: null source/fstype/data with MS_PRIVATE is the documented
    // propagation-change form.
    let rc = unsafe {
        libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            (MS_PRIVATE | MS_REC) as libc::c_ulong,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }

    // 4. Make the rootfs a mount point (pivot_root requires one).
    // SAFETY: bind-mounting a directory onto itself.
    let rc = unsafe {
        libc::mount(
            root_c.as_ptr(),
            root_c.as_ptr(),
            std::ptr::null(),
            (MS_BIND | MS_REC) as libc::c_ulong,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }

    // 5. pivot_root: the rootfs becomes /, the old root stacks at .mv-old
    //    and is detached (the host fs is gone from this namespace).
    let old_dir = root.join(".mv-old");
    std::fs::create_dir(&old_dir).ok(); // may exist from a previous run
    let old_c = std::ffi::CString::new(old_dir.as_os_str().as_bytes())
        .map_err(|_| io::Error::other("old root path contains NUL"))?;
    // SAFETY: both paths are valid; new root is a mount point from step 4.
    if unsafe { libc::syscall(libc::SYS_pivot_root, root_c.as_ptr(), old_c.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: detach the stacked old root; / is the rootfs now.
    let rc = unsafe { libc::umount2(c"/.mv-old".as_ptr(), MNT_DETACH) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    std::fs::remove_dir("/.mv-old").ok();
    // SAFETY: cwd may be outside the new root after the pivot.
    unsafe { libc::chdir(c"/".as_ptr()) };

    // 6. Stage 16: a read-only container remounts the new root MS_RDONLY.
    //    The pivot root is the bind mount from step 4, so this is a
    //    bind-remount (MS_REMOUNT|MS_BIND|MS_RDONLY) — the form that flips
    //    per-mount flags without touching the superblock.
    if read_only {
        // SAFETY: null source/fstype/data with MS_REMOUNT is the documented
        // remount form; we own this mount namespace.
        let rc = unsafe {
            libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                (MS_REMOUNT | MS_BIND | MS_RDONLY) as libc::c_ulong,
                std::ptr::null(),
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }

    // The 9P layer resolves against this fd — now the namespace root.
    // SAFETY: opening the new root as a capability handle.
    let fd = unsafe { libc::open(c"/".as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fork a child, pivot it into a temp dir, and verify: the inside file
    /// is reachable, the host fs is gone (a host path is ENOENT), and the
    /// parent is unaffected.
    #[test]
    fn pivot_confines_the_child() {
        let dir = std::env::temp_dir().join(format!("mv-ns-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("inside"), b"x").unwrap();
        // SAFETY: fork; the child only sandboxes itself and _exits.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            let code = (|| -> i32 {
                if pivot_into(&dir, false).is_err() {
                    return 3; // namespaces unavailable: inconclusive
                }
                // Inside the new root, /inside exists.
                if std::fs::read("/inside").is_err() {
                    return 4;
                }
                // The host's /etc/hostname is unreachable (ENOENT, not EACCES:
                // the host fs simply does not exist here anymore).
                if std::fs::read("/etc/hostname").is_ok() {
                    return 5;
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
        // code 3 (no user namespaces) is an acceptable skip; anything else
        // must be a real success — on this host the pivot works, so a skip
        // here would hide a regression.
        assert_eq!(code, 0, "pivot child failed: code {code}");
    }
}
