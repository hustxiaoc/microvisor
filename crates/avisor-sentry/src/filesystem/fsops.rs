//! File-surface sweep (Stage 5): the mutating path operations and `statx`.
//!
//! These handlers extend the Stage 2 read-only file surface with the
//! operations everyday programs need: `chmod`/`fchmod(at[2])`,
//! `chown`/`fchown(at)`, `truncate`/`ftruncate`, `rename(at[2])`,
//! `symlink(at)`, `fsync`/`fdatasync`, and `statx`. gVisor implements each
//! against its own `vfs` objects ([`pkg/sentry/syscalls/linux/sys_file.go`](https://github.com/google/gvisor/blob/master/pkg/sentry/syscalls/linux/sys_file.go));
//! we have no VFS, so the calls map onto two mechanisms we do have:
//!
//! - **fid-based** (`fchmod`, `ftruncate`, `fsync`, ...): a `Tsetattr`/`Tfsync`
//!   9P extension applied to the open fid. Stdio/pre-jump fds CONTINUE — the
//!   kernel executes against the real fd, which is the honest answer for a
//!   descriptor the Gofer does not own.
//! - **path-based** (`chmod`, `rename`, `symlink`, `truncate`, ...): the
//!   Sentry resolves the virtual path (cwd, dirfd, `..` normalization) and
//!   the Gofer confines the operation with the same `openat2(RESOLVE_IN_ROOT)`
//!   discipline as Stage 2: either an `O_PATH` open plus `fchmodat`-style
//!   execution, or a direct `renameat2`/`symlinkat` between two confined
//!   parent handles.
//!
//! `statx` fills the 256-byte `struct statx` from the 144-byte `struct stat`
//! the Gofer already passes through; birth time and attributes are reported
//! as unsupported (`stx_mask` without `STATX_BTIME`), matching what several
//! filesystems do.

use avisor_abi::errno;
use avisor_abi::p9::SETATTR_ATIME;
use avisor_abi::p9::SETATTR_GID;
use avisor_abi::p9::SETATTR_MODE;
use avisor_abi::p9::SETATTR_MTIME;
use avisor_abi::p9::SETATTR_SIZE;
use avisor_abi::p9::SETATTR_UID;

use crate::child_mem;
use crate::fs::FdEntry;
use crate::handlers::{Kernel, errno_of};
use crate::seccomp::Response;
use crate::task::Task;
use crate::trace;

/// `AT_SYMLINK_NOFOLLOW` / `AT_EMPTY_PATH` (the only statx/fchownat flags we
/// honor; the Gofer's confinement does the enforcement).
const AT_SYMLINK_NOFOLLOW: u32 = 0x100;
const AT_EMPTY_PATH: u32 = 0x1000;
/// `RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT`.
const RENAME_ALLOWED: u32 = 0x7;

/// Open flags for the O_PATH pin used by the both-fields-unchanged fchown
/// check and by `fsync`-adjacent dances.
const O_PATH: u32 = libc::O_PATH as u32;

/// Read-only extended-attribute operations currently report `EOPNOTSUPP`.
///
/// Linux filesystems are allowed to reject xattrs with `EOPNOTSUPP`, and
/// applications such as Vim treat that as a filesystem capability result.
/// Returning `ENOSYS` is observably different: Vim's save-time metadata-copy
/// path can cast the `-1` result to `size_t`, then request `SIZE_MAX` bytes
/// and print `E342`. Full xattr transport requires a dedicated 9P extension;
/// until that stage, this explicit result preserves safe Linux semantics and
/// keeps the Sentry from touching host files directly.
pub fn sys_xattr_unsupported() -> Response {
    Response::ReturnErrno(errno::EOPNOTSUPP)
}

/// `utimes(path, timeval[2])` — update access and modification timestamps.
///
/// A null timeval pointer selects the current time for both fields. Explicit
/// microseconds must be below one million. The Sentry resolves the path, then
/// delegates the actual host metadata mutation to the Gofer.
pub async fn sys_utimes(k: &Kernel, t: &Task, path: u64, times: u64) -> Response {
    let (atime_sec, atime_nsec, mtime_sec, mtime_nsec) = if times == 0 {
        (0, libc::UTIME_NOW, 0, libc::UTIME_NOW)
    } else {
        let bytes = match child_mem::read(t.mem_pid(), times, 32) {
            Ok(bytes) => bytes,
            Err(error) => return Response::ReturnErrno(errno_of(&error)),
        };
        let atime_sec = i64::from_le_bytes(bytes[0..8].try_into().unwrap());
        let atime_usec = i64::from_le_bytes(bytes[8..16].try_into().unwrap());
        let mtime_sec = i64::from_le_bytes(bytes[16..24].try_into().unwrap());
        let mtime_usec = i64::from_le_bytes(bytes[24..32].try_into().unwrap());
        if !(0..1_000_000).contains(&atime_usec) || !(0..1_000_000).contains(&mtime_usec) {
            return Response::ReturnErrno(errno::EINVAL);
        }
        (atime_sec, atime_usec * 1000, mtime_sec, mtime_usec * 1000)
    };
    set_path_times(
        k,
        t,
        avisor_abi::AT_FDCWD as u64,
        path,
        false,
        [atime_sec, atime_nsec, mtime_sec, mtime_nsec],
    )
    .await
}

/// `utimensat(dirfd, path, timespec[2], flags)` — nanosecond timestamps.
///
/// `UTIME_NOW` and `UTIME_OMIT` are forwarded to the Gofer's confined
/// `utimensat(2)`. A null path means `futimens(dirfd, times)` on Linux and is
/// handled through the existing fid; `AT_SYMLINK_NOFOLLOW` applies only to
/// pathname targets.
pub async fn sys_utimensat(
    k: &Kernel,
    t: &Task,
    dirfd: u64,
    path: u64,
    times: u64,
    flags: u64,
) -> Response {
    let flags = flags as u32;
    if path == 0 && flags != 0 {
        return Response::ReturnErrno(errno::EINVAL);
    }
    if path != 0 && flags & !AT_SYMLINK_NOFOLLOW != 0 {
        return Response::ReturnErrno(errno::EINVAL);
    }
    let values = if times == 0 {
        [0, libc::UTIME_NOW, 0, libc::UTIME_NOW]
    } else {
        let bytes = match child_mem::read(t.mem_pid(), times, 32) {
            Ok(bytes) => bytes,
            Err(error) => return Response::ReturnErrno(errno_of(&error)),
        };
        let values = [
            i64::from_le_bytes(bytes[0..8].try_into().unwrap()),
            i64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            i64::from_le_bytes(bytes[16..24].try_into().unwrap()),
            i64::from_le_bytes(bytes[24..32].try_into().unwrap()),
        ];
        for nanoseconds in [values[1], values[3]] {
            if !(0..1_000_000_000).contains(&nanoseconds)
                && !matches!(nanoseconds, libc::UTIME_NOW | libc::UTIME_OMIT)
            {
                return Response::ReturnErrno(errno::EINVAL);
            }
        }
        values
    };
    if path == 0 {
        return set_fid_times(k, t, dirfd, values).await;
    }
    set_path_times(k, t, dirfd, path, flags & AT_SYMLINK_NOFOLLOW != 0, values).await
}

/// Apply `futimens` semantics to one virtual descriptor through its Gofer fid.
async fn set_fid_times(k: &Kernel, t: &Task, fd: u64, values: [i64; 4]) -> Response {
    let mut mask = 0;
    if values[1] != libc::UTIME_OMIT {
        mask |= SETATTR_ATIME;
    }
    if values[3] != libc::UTIME_OMIT {
        mask |= SETATTR_MTIME;
    }
    let attrs = crate::p9client::Setattr {
        mask,
        atime_sec: values[0],
        atime_nsec: values[1],
        mtime_sec: values[2],
        mtime_nsec: values[3],
        ..Default::default()
    };
    match fid_of_entry(k, t, fd) {
        FdTarget::Fid(fid) => match k.gofer.lock().await.setattr(fid, &attrs).await {
            Ok(()) => Response::ReturnValue(0),
            Err(error) => Response::ReturnErrno(errno_of(&error)),
        },
        FdTarget::Real => Response::Continue,
        FdTarget::HostFd(host_fd) => {
            let times = [
                libc::timespec {
                    tv_sec: values[0],
                    tv_nsec: values[1],
                },
                libc::timespec {
                    tv_sec: values[2],
                    tv_nsec: values[3],
                },
            ];
            // SAFETY: host_fd is owned by the supervisor and `times` contains
            // the exact two timespec values required by futimens(3).
            if unsafe { libc::futimens(host_fd, times.as_ptr()) } != 0 {
                return Response::ReturnErrno(errno_of(&std::io::Error::last_os_error()));
            }
            Response::ReturnValue(0)
        }
        FdTarget::Err(error) => Response::ReturnErrno(error),
    }
}

/// Resolve one timestamp target and issue its confined Gofer setattr.
async fn set_path_times(
    k: &Kernel,
    t: &Task,
    dirfd: u64,
    path: u64,
    nofollow: bool,
    values: [i64; 4],
) -> Response {
    let resolved = match k.resolve_path_ex(t, dirfd, path, !nofollow).await {
        Ok(resolved) => resolved,
        Err(error) => return Response::ReturnErrno(error),
    };
    if let Err(error) = k.ensure_writable(&resolved) {
        return Response::ReturnErrno(error);
    }
    let mut mask = 0;
    if values[1] != libc::UTIME_OMIT {
        mask |= SETATTR_ATIME;
    }
    if values[3] != libc::UTIME_OMIT {
        mask |= SETATTR_MTIME;
    }
    let attrs = crate::p9client::Setattr {
        nofollow,
        mask,
        atime_sec: values[0],
        atime_nsec: values[1],
        mtime_sec: values[2],
        mtime_nsec: values[3],
        ..Default::default()
    };
    match k.gofer.lock().await.setattr_path(&resolved, &attrs).await {
        Ok(()) => Response::ReturnValue(0),
        Err(error) => Response::ReturnErrno(errno_of(&error)),
    }
}

// ---------------------------------------------------------------------------
// chmod / chown family
// ---------------------------------------------------------------------------

/// `fchmodat2(dirfd, path, mode, flags)` — also backs `chmod(2)`,
/// `fchmodat(2)`, and glibc's `chmod` (which emits 452 directly). `flags`
/// other than `AT_SYMLINK_NOFOLLOW` are refused (`fchmodat2`'s whole point
/// over `fchmodat`); `chmod` never applies the umask (unlike open/mkdir).
pub async fn sys_fchmodat(
    k: &Kernel,
    t: &Task,
    dirfd: u64,
    path: u64,
    mode: u64,
    flags: u32,
) -> Response {
    if flags & !AT_SYMLINK_NOFOLLOW != 0 {
        return Response::ReturnErrno(errno::EINVAL);
    }
    let resolved = match k
        .resolve_path_ex(t, dirfd, path, flags & AT_SYMLINK_NOFOLLOW == 0)
        .await
    {
        Ok(r) => r,
        Err(e) => return Response::ReturnErrno(e),
    };
    // Stage 16: metadata changes on a read-only mount are EROFS (`man 2 chmod`).
    if let Err(e) = k.ensure_writable(&resolved) {
        return Response::ReturnErrno(e);
    }
    // umask does NOT apply to chmod (man 2 chmod); the mode is taken as-is.
    if let Some((fs, rel)) = k.tmpfs_of(&resolved) {
        return match fs.lookup(&rel) {
            Ok(Some(node)) => {
                node.mode
                    .store(mode as u32, std::sync::atomic::Ordering::Relaxed);
                Response::ReturnValue(0)
            }
            Ok(None) => Response::ReturnErrno(errno::ENOENT),
            Err(e) => Response::ReturnErrno(e),
        };
    }
    let attrs = crate::p9client::Setattr {
        nofollow: flags & AT_SYMLINK_NOFOLLOW != 0,
        mask: SETATTR_MODE,
        mode: mode as u32,
        ..Default::default()
    };
    let rc = k.gofer.lock().await.setattr_path(&resolved, &attrs).await;
    match rc {
        Ok(()) => Response::ReturnValue(0),
        Err(e) => Response::ReturnErrno(errno_of(&e)),
    }
}

/// `fchmod(fd, mode)` — fid-based setattr; stdio/pre-jump fds CONTINUE so
/// the kernel answers against the real fd (ENOTTY on pipes, real change on
/// a tty-backed regular file is impossible, matching native behavior where
/// fchmod on a terminal fails).
pub async fn sys_fchmod(k: &Kernel, t: &Task, fd: u64, mode: u64) -> Response {
    match fid_of_entry(k, t, fd) {
        FdTarget::Fid(fid) => match k
            .gofer
            .lock()
            .await
            .setattr(
                fid,
                &crate::p9client::Setattr {
                    mask: SETATTR_MODE,
                    mode: mode as u32,
                    ..Default::default()
                },
            )
            .await
        {
            Ok(()) => Response::ReturnValue(0),
            Err(e) => Response::ReturnErrno(errno_of(&e)),
        },
        FdTarget::Real => Response::Continue,
        FdTarget::HostFd(host_fd) => {
            // SAFETY: host_fd is our own /dev/tty handle.
            if unsafe { libc::fchmod(host_fd, mode as libc::mode_t) } != 0 {
                return Response::ReturnErrno(errno_of(&std::io::Error::last_os_error()));
            }
            Response::ReturnValue(0)
        }
        FdTarget::Err(e) => Response::ReturnErrno(e),
    }
}

/// `fchownat(dirfd, path, uid, gid, flags)` — also backs `chown`/`lchown`
/// (glibc routes both through 339). A `uid`/`gid` of -1 leaves the field
/// unchanged, per `man 2 chown`.
pub async fn sys_fchownat(
    k: &Kernel,
    t: &Task,
    dirfd: u64,
    path: u64,
    uid: u64,
    gid: u64,
    flags: u32,
) -> Response {
    if flags & !AT_SYMLINK_NOFOLLOW != 0 {
        return Response::ReturnErrno(errno::EINVAL);
    }
    let resolved = match k
        .resolve_path_ex(t, dirfd, path, flags & AT_SYMLINK_NOFOLLOW == 0)
        .await
    {
        Ok(r) => r,
        Err(e) => return Response::ReturnErrno(e),
    };
    // Stage 16: ownership changes on a read-only mount are EROFS (`man 2 chown`).
    if let Err(e) = k.ensure_writable(&resolved) {
        return Response::ReturnErrno(e);
    }
    let (uid, gid) = (uid as u32, gid as u32);
    let mask = if uid as i32 != -1 { SETATTR_UID } else { 0 }
        | if gid as i32 != -1 { SETATTR_GID } else { 0 };
    if let Some((fs, rel)) = k.tmpfs_of(&resolved) {
        return match fs.lookup(&rel) {
            Ok(Some(node)) => {
                if mask & SETATTR_UID != 0 {
                    node.uid.store(uid, std::sync::atomic::Ordering::Relaxed);
                }
                if mask & SETATTR_GID != 0 {
                    node.gid.store(gid, std::sync::atomic::Ordering::Relaxed);
                }
                Response::ReturnValue(0)
            }
            Ok(None) => Response::ReturnErrno(errno::ENOENT),
            Err(e) => Response::ReturnErrno(e),
        };
    }
    if mask == 0 {
        // Both fields "unchanged": the call still validates the path.
        return match access_check(k, &resolved, flags).await {
            Ok(()) => Response::ReturnValue(0),
            Err(e) => Response::ReturnErrno(e),
        };
    }
    let attrs = crate::p9client::Setattr {
        nofollow: flags & AT_SYMLINK_NOFOLLOW != 0,
        mask,
        uid,
        gid,
        ..Default::default()
    };
    let rc = k.gofer.lock().await.setattr_path(&resolved, &attrs).await;
    match rc {
        Ok(()) => Response::ReturnValue(0),
        Err(e) => Response::ReturnErrno(errno_of(&e)),
    }
}

/// `fchown(fd, uid, gid)` — fid-based; stdio/pre-jump CONTINUE.
pub async fn sys_fchown(k: &Kernel, t: &Task, fd: u64, uid: u64, gid: u64) -> Response {
    match fid_of_entry(k, t, fd) {
        FdTarget::Fid(fid) => {
            let mask = if uid as i32 != -1 { SETATTR_UID } else { 0 }
                | if gid as i32 != -1 { SETATTR_GID } else { 0 };
            let attrs = crate::p9client::Setattr {
                mask,
                uid: uid as u32,
                gid: gid as u32,
                ..Default::default()
            };
            match k.gofer.lock().await.setattr(fid, &attrs).await {
                Ok(()) => Response::ReturnValue(0),
                Err(e) => Response::ReturnErrno(errno_of(&e)),
            }
        }
        FdTarget::Real => Response::Continue,
        FdTarget::HostFd(host_fd) => {
            // SAFETY: host_fd is our own /dev/tty handle; -1 fields unchanged.
            if unsafe { libc::fchown(host_fd, uid as u32, gid as u32) } != 0 {
                return Response::ReturnErrno(errno_of(&std::io::Error::last_os_error()));
            }
            Response::ReturnValue(0)
        }
        FdTarget::Err(e) => Response::ReturnErrno(e),
    }
}

// ---------------------------------------------------------------------------
// truncate
// ---------------------------------------------------------------------------

/// `truncate(path, len)` — path-based size setattr. The Gofer opens the file
/// writable (so the permission check matches `man 2 truncate`: the file must
/// be writable) and applies `ftruncate`.
pub async fn sys_truncate(k: &Kernel, t: &Task, path: u64, len: u64) -> Response {
    let resolved = match k
        .resolve_path_pub(t, avisor_abi::AT_FDCWD as u64, path)
        .await
    {
        Ok(r) => r,
        Err(e) => return Response::ReturnErrno(e),
    };
    // Stage 16: truncating on a read-only mount is EROFS (`man 2 truncate`).
    if let Err(e) = k.ensure_writable(&resolved) {
        return Response::ReturnErrno(e);
    }
    if let Some((fs, rel)) = k.tmpfs_of(&resolved) {
        return match fs.lookup(&rel) {
            Ok(Some(node)) => {
                let crate::tmpfs::TmpfsKind::File(content) = &node.kind else {
                    return Response::ReturnErrno(errno::EISDIR);
                };
                content.lock().unwrap().resize(len as usize, 0);
                Response::ReturnValue(0)
            }
            Ok(None) => Response::ReturnErrno(errno::ENOENT),
            Err(e) => Response::ReturnErrno(e),
        };
    }
    let attrs = crate::p9client::Setattr {
        mask: SETATTR_SIZE,
        size: len,
        ..Default::default()
    };
    let rc = k.gofer.lock().await.setattr_path(&resolved, &attrs).await;
    match rc {
        Ok(()) => Response::ReturnValue(0),
        Err(e) => Response::ReturnErrno(errno_of(&e)),
    }
}

/// `ftruncate(fd, len)` — fid-based; stdio/pre-jump CONTINUE (the kernel
/// returns EINVAL on non-extendable fds, which is the honest native answer
/// for e.g. pipes). A writable MemFile (memfd) resizes its content.
pub async fn sys_ftruncate(k: &Kernel, t: &Task, fd: u64, len: u64) -> Response {
    // memfd: resize the in-Sentry content (zero-fill on extension).
    let mem = {
        let files = t.proc_.files.lock().unwrap();
        match files.get(fd as u32 as i32) {
            Some(FdEntry::MemFile(state)) => Some(state.clone()),
            _ => None,
        }
    };
    if let Some(state) = mem {
        let mut st = state.lock().unwrap();
        if !st.writable {
            return Response::ReturnErrno(errno::EINVAL);
        }
        st.content.resize(len as usize, 0);
        return Response::ReturnValue(0);
    }
    match fid_of_entry(k, t, fd) {
        FdTarget::Fid(fid) => match k
            .gofer
            .lock()
            .await
            .setattr(
                fid,
                &crate::p9client::Setattr {
                    mask: SETATTR_SIZE,
                    size: len,
                    ..Default::default()
                },
            )
            .await
        {
            Ok(()) => Response::ReturnValue(0),
            Err(e) => Response::ReturnErrno(errno_of(&e)),
        },
        FdTarget::Real => Response::Continue,
        FdTarget::HostFd(host_fd) => {
            // SAFETY: host_fd is our own /dev/tty handle (ftruncate on a
            // terminal fails EINVAL natively, which passes through).
            if unsafe { libc::ftruncate(host_fd, len as libc::off_t) } != 0 {
                return Response::ReturnErrno(errno_of(&std::io::Error::last_os_error()));
            }
            Response::ReturnValue(0)
        }
        FdTarget::Err(e) => Response::ReturnErrno(e),
    }
}

// ---------------------------------------------------------------------------
// rename / symlink
// ---------------------------------------------------------------------------

/// `renameat2(olddirfd, old, newdirfd, new, flags)` — also backs `rename`
/// and `renameat`. Both paths resolve virtually; the Gofer confines both
/// parents and executes `renameat2(2)` with the guest's flags.
pub async fn sys_renameat2(
    k: &Kernel,
    t: &Task,
    oldfd: u64,
    old: u64,
    newfd: u64,
    new: u64,
    flags: u64,
) -> Response {
    if flags as u32 & !RENAME_ALLOWED != 0 {
        return Response::ReturnErrno(errno::EINVAL);
    }
    // Neither path's final component is followed: rename moves the name
    // itself (a symlink is renamed, not its target).
    let old = match k.resolve_path_ex(t, oldfd, old, false).await {
        Ok(r) => r,
        Err(e) => return Response::ReturnErrno(e),
    };
    let new = match k.resolve_path_ex(t, newfd, new, false).await {
        Ok(r) => r,
        Err(e) => return Response::ReturnErrno(e),
    };
    // Stage 16: rename is a write to BOTH parent directories; either side
    // on a read-only mount makes it EROFS (`man 2 rename`).
    if let Err(e) = k
        .ensure_writable(&old)
        .and_then(|()| k.ensure_writable(&new))
    {
        return Response::ReturnErrno(e);
    }
    if let (Some((ofs, orel)), Some((nfs, nrel))) = (k.tmpfs_of(&old), k.tmpfs_of(&new)) {
        if !std::sync::Arc::ptr_eq(&ofs, &nfs) {
            return Response::ReturnErrno(errno::EXDEV); // cross-filesystem rename
        }
        return match ofs.rename(&orel, &nrel) {
            Ok(()) => Response::ReturnValue(0),
            Err(e) => Response::ReturnErrno(e),
        };
    }
    match k.gofer.lock().await.rename(&old, &new, flags as u32).await {
        Ok(()) => {
            k.dentry.invalidate(&old);
            k.dentry.invalidate(&new);
            Response::ReturnValue(0)
        }
        Err(e) => Response::ReturnErrno(errno_of(&e)),
    }
}

/// `symlinkat(target, dirfd, path)` — also backs `symlink`. The target is
/// stored verbatim (read from the child, never resolved); only the link's
/// own path goes through virtual resolution.
pub async fn sys_symlinkat(k: &Kernel, t: &Task, target: u64, dirfd: u64, path: u64) -> Response {
    let target = match child_mem::read_cstr(t.mem_pid(), target, 4096) {
        Ok(s) => s,
        Err(e) => return Response::ReturnErrno(errno_of(&e)),
    };
    let resolved = match k.resolve_path_ex(t, dirfd, path, false).await {
        Ok(r) => r,
        Err(e) => return Response::ReturnErrno(e),
    };
    // Stage 16: creating a link on a read-only mount is EROFS.
    if let Err(e) = k.ensure_writable(&resolved) {
        return Response::ReturnErrno(e);
    }
    if let Some((fs, rel)) = k.tmpfs_of(&resolved) {
        return match fs.symlink(&target, &rel) {
            Ok(()) => Response::ReturnValue(0),
            Err(e) => Response::ReturnErrno(e),
        };
    }
    match k.gofer.lock().await.symlink(&target, &resolved).await {
        Ok(()) => {
            k.dentry.invalidate(&resolved);
            Response::ReturnValue(0)
        }
        Err(e) => Response::ReturnErrno(errno_of(&e)),
    }
}

/// `linkat(olddirfd, old, newdirfd, new, flags)` — also backs `link`.
/// Hard links stay inside the root (both parents are confined in the Gofer).
/// `AT_SYMLINK_FOLLOW` is not honored (documented): the existing path's
/// final symlink is never dereferenced, matching linkat's default.
pub async fn sys_linkat(
    k: &Kernel,
    t: &Task,
    oldfd: u64,
    old: u64,
    newfd: u64,
    new: u64,
    flags: u64,
) -> Response {
    if flags != 0 {
        return Response::ReturnErrno(errno::EINVAL);
    }
    // linkat's default: the existing path's final symlink is not
    // dereferenced; the new name is not followed either.
    let old = match k.resolve_path_ex(t, oldfd, old, false).await {
        Ok(r) => r,
        Err(e) => return Response::ReturnErrno(e),
    };
    let new = match k.resolve_path_ex(t, newfd, new, false).await {
        Ok(r) => r,
        Err(e) => return Response::ReturnErrno(e),
    };
    // Stage 16: link creation writes the new parent directory's mount.
    if let Err(e) = k.ensure_writable(&new) {
        return Response::ReturnErrno(e);
    }
    if let (Some((ofs, orel)), Some((nfs, nrel))) = (k.tmpfs_of(&old), k.tmpfs_of(&new)) {
        if !std::sync::Arc::ptr_eq(&ofs, &nfs) {
            return Response::ReturnErrno(errno::EXDEV);
        }
        return match ofs.link(&orel, &nrel) {
            Ok(()) => Response::ReturnValue(0),
            Err(e) => Response::ReturnErrno(e),
        };
    }
    match k.gofer.lock().await.link(&old, &new).await {
        Ok(()) => {
            k.dentry.invalidate(&new);
            Response::ReturnValue(0)
        }
        Err(e) => Response::ReturnErrno(errno_of(&e)),
    }
}

// ---------------------------------------------------------------------------
// fsync family
// ---------------------------------------------------------------------------

/// `mount(source, target, fstype, flags, data)` — Stage 8: tmpfs only.
///
/// The target must be an existing directory; the new instance is an empty
/// Sentry-side tmpfs (the previous contents of the mount point are hidden,
/// like Linux). Other filesystem types are `ENODEV` (gVisor virtualizes
/// more; we document the subset).
pub async fn sys_mount(
    k: &Kernel,
    t: &Task,
    _source: u64,
    target: u64,
    fstype: u64,
    _flags: u64,
    _data: u64,
) -> Response {
    let fstype = match child_mem::read_cstr(t.mem_pid(), fstype, 64) {
        Ok(s) => s,
        Err(e) => return Response::ReturnErrno(errno_of(&e)),
    };
    if fstype != "tmpfs" {
        trace!("mount fstype={fstype:?} -> ENODEV (only tmpfs is virtualized)");
        return Response::ReturnErrno(errno::ENODEV);
    }
    let resolved = match k
        .resolve_path_ex(t, avisor_abi::AT_FDCWD as u64, target, true)
        .await
    {
        Ok(r) => r,
        Err(e) => return Response::ReturnErrno(e),
    };
    // The mount point must be an existing directory in whatever mount
    // currently owns it.
    let is_dir = if let Some((kind, rel)) = k.synth_of(&resolved) {
        crate::procfs::is_dir(kind, &rel)
    } else if let Some((fs, rel)) = k.tmpfs_of(&resolved) {
        matches!(fs.lookup(&rel), Ok(Some(n)) if matches!(n.kind, crate::tmpfs::TmpfsKind::Dir(_)))
    } else {
        match k.gofer.lock().await.getattr_path(&resolved, false).await {
            Ok(stat) => stat
                .get(24..28)
                .map(|b| u32::from_le_bytes(b.try_into().unwrap()) & libc::S_IFMT == libc::S_IFDIR)
                .unwrap_or(false),
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        }
    };
    if !is_dir {
        return Response::ReturnErrno(errno::ENOTDIR);
    }
    let fs = crate::tmpfs::Tmpfs::new();
    // MS_RDONLY (1) is honored so a guest can mount scratch space read-only.
    let ro = _flags & 1 != 0;
    match k
        .vfs
        .write()
        .unwrap()
        .mount(resolved.clone(), crate::vfs::MountKind::Tmpfs(fs), ro)
    {
        Ok(()) => {
            k.dentry.invalidate_all();
            trace!("mount tmpfs at /{resolved}");
            Response::ReturnValue(0)
        }
        Err(e) => Response::ReturnErrno(e),
    }
}

/// `umount2(target, flags)` — Stage 8: detach a tmpfs mount. `EBUSY` while
/// any fd references the instance (like Linux); built-in mounts are `EINVAL`.
pub async fn sys_umount2(k: &Kernel, t: &Task, target: u64, _flags: u64) -> Response {
    let resolved = match k
        .resolve_path_ex(t, avisor_abi::AT_FDCWD as u64, target, true)
        .await
    {
        Ok(r) => r,
        Err(e) => return Response::ReturnErrno(e),
    };
    let fs_id = {
        let vfs = k.vfs.read().unwrap();
        let (mi, rel) = vfs.locate(&resolved);
        if !rel.is_empty() {
            return Response::ReturnErrno(errno::EINVAL); // not a mount point
        }
        match vfs.kind(mi) {
            crate::vfs::MountKind::Tmpfs(fs) => fs.id,
            _ => return Response::ReturnErrno(errno::EINVAL),
        }
    };
    // EBUSY while any fd in any sandbox task references this instance.
    let busy = {
        let tasks = k.tasks.lock().unwrap();
        tasks.tids().iter().any(|tid| {
            tasks.get(*tid).is_some_and(|task| {
                let files = task.proc_.files.lock().unwrap();
                files.table_values().any(|e| {
                    matches!(
                        e,
                        FdEntry::TmpfsFile { fs_id: id, .. } | FdEntry::TmpfsDir { fs_id: id, .. }
                            if *id == fs_id
                    )
                })
            })
        })
    };
    if busy {
        return Response::ReturnErrno(errno::EBUSY);
    }
    match k.vfs.write().unwrap().umount(&resolved) {
        Ok(_) => {
            k.dentry.invalidate_all();
            trace!("umount /{resolved}");
            Response::ReturnValue(0)
        }
        Err(e) => Response::ReturnErrno(e),
    }
}

/// `fsync(fd)` / `fdatasync(fd)` — fid-based; stdio/pre-jump CONTINUE.
pub async fn sys_fsync(k: &Kernel, t: &Task, fd: u64, datasync: bool) -> Response {
    match fid_of_entry(k, t, fd) {
        FdTarget::Fid(fid) => match k.gofer.lock().await.fsync(fid, datasync).await {
            Ok(()) => Response::ReturnValue(0),
            Err(e) => Response::ReturnErrno(errno_of(&e)),
        },
        FdTarget::Real => Response::Continue,
        FdTarget::HostFd(host_fd) => {
            // fsync on a host fd can block in the kernel's writeback path
            // without bound: run it on the blocking pool so a slow flush
            // never pins a tokio executor worker.
            let ret = tokio::task::spawn_blocking(move || {
                // SAFETY: host_fd is our own /dev/tty handle (fsync on a
                // terminal fails EINVAL natively, which passes through).
                if datasync {
                    unsafe { libc::fdatasync(host_fd) }
                } else {
                    unsafe { libc::fsync(host_fd) }
                }
            })
            .await;
            match ret {
                Ok(0) => Response::ReturnValue(0),
                Ok(_) => Response::ReturnErrno(errno_of(&std::io::Error::last_os_error())),
                Err(_) => Response::ReturnErrno(errno::EIO),
            }
        }
        // Linux answers EINVAL for fsync on pipes/sockets.
        FdTarget::Err(e) => Response::ReturnErrno(e),
    }
}

/// `syncfs(fd)` — a whole-filesystem sync. Our "filesystem" is the Gofer's
/// view of the host fs; an honest global flush is `sync(2)`, which the
/// Sentry performs on the Gofer's behalf. Cheap and correct enough.
pub async fn sys_syncfs(k: &Kernel) -> Response {
    let _ = k;
    // sync(2) walks every superblock's writeback and can block for seconds
    // under load — far too long to hold a tokio executor worker, so it runs
    // on the blocking pool.
    let _ = tokio::task::spawn_blocking(|| {
        // SAFETY: sync(2) touches no userspace memory and cannot fail.
        unsafe { libc::sync() };
    })
    .await;
    Response::ReturnValue(0)
}

// ---------------------------------------------------------------------------
// statx
// ---------------------------------------------------------------------------

/// `statx(dirfd, path, flags, mask, struct statx *)` — the modern stat.
///
/// Fills `STATX_BASIC_STATS` from the Gofer's raw `struct stat`; birth time
/// and attributes stay unreported (mask bits clear), which several real
/// filesystems do too. `AT_EMPTY_PATH` with an empty path stats the fd
/// itself — for stdio that means CONTINUE, so the kernel fstats the real fd.
pub async fn sys_statx(
    k: &Kernel,
    t: &Task,
    dirfd: u64,
    path: u64,
    flags: u64,
    mask: u64,
    out: u64,
) -> Response {
    const STATX_SYNC_TYPE: u64 = 0x6000; // ASYNC | FORCE_SYNC | DONT_SYNC
    // AT_NO_AUTOMOUNT (0x800) is what glibc's lstat passes on modern
    // systems; automounts do not exist in the virtual VFS, so it is a
    // documented no-op (its absence here broke `ls -l` — Stage 17).
    const AT_NO_AUTOMOUNT: u64 = 0x800;
    if flags
        & !(AT_SYMLINK_NOFOLLOW as u64 | AT_EMPTY_PATH as u64 | STATX_SYNC_TYPE | AT_NO_AUTOMOUNT)
        != 0
    {
        return Response::ReturnErrno(errno::EINVAL);
    }
    if out == 0 {
        return Response::ReturnErrno(errno::EFAULT);
    }
    let empty_path = {
        // Peek the path string: empty + AT_EMPTY_PATH means "stat the fd".
        let p = match child_mem::read_cstr(t.mem_pid(), path, 4096) {
            Ok(p) => p,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        p.is_empty()
    };
    let stat: Vec<u8> = if empty_path && flags as u32 & AT_EMPTY_PATH != 0 {
        match stat_fd(k, t, dirfd as u32 as i32).await {
            Ok(s) => s,
            Err(FdErr::Real) => return Response::Continue,
            Err(FdErr::Errno(e)) => return Response::ReturnErrno(e),
        }
    } else if empty_path {
        return Response::ReturnErrno(errno::ENOENT);
    } else {
        let follow = flags as u32 & AT_SYMLINK_NOFOLLOW == 0;
        let resolved = match k.resolve_path_ex(t, dirfd, path, follow).await {
            Ok(r) => r,
            Err(e) => return Response::ReturnErrno(e),
        };
        if let Some((kind, rel)) = k.synth_of(&resolved) {
            // Synthetic mounts: the same stat rules newfstatat uses.
            return match crate::procfs::stat_of(k, t, kind, &rel) {
                Ok(st) => {
                    let bytes = unsafe {
                        std::slice::from_raw_parts(
                            &st as *const libc::stat as *const u8,
                            size_of::<libc::stat>(),
                        )
                    };
                    let statx = statx_of_stat(bytes);
                    match child_mem::write(t.mem_pid(), out, &statx) {
                        Ok(()) => Response::ReturnValue(0),
                        Err(e) => Response::ReturnErrno(errno_of(&e)),
                    }
                }
                Err(e) => Response::ReturnErrno(e),
            };
        }
        if let Some(special) = k.special_file_of(&resolved) {
            // Stage 16 container files: bind file → ro regular file; mask →
            // the /dev/null char device (mirrors newfstatat).
            let bytes = match special {
                Ok(content) => {
                    crate::handlers::fake_stat(libc::S_IFREG | 0o444, content.len() as u64)
                }
                Err(()) => crate::handlers::fake_stat(libc::S_IFCHR | 0o666, 0),
            };
            let statx = statx_of_stat(&bytes);
            return match child_mem::write(t.mem_pid(), out, &statx) {
                Ok(()) => Response::ReturnValue(0),
                Err(e) => Response::ReturnErrno(errno_of(&e)),
            };
        }
        if let Some((fs, rel)) = k.tmpfs_of(&resolved) {
            return match fs.lookup(&rel) {
                Ok(Some(node)) => {
                    let statx = statx_of_stat(&crate::tmpfs::stat_of(&node));
                    match child_mem::write(t.mem_pid(), out, &statx) {
                        Ok(()) => Response::ReturnValue(0),
                        Err(e) => Response::ReturnErrno(errno_of(&e)),
                    }
                }
                Ok(None) => Response::ReturnErrno(errno::ENOENT),
                Err(e) => Response::ReturnErrno(e),
            };
        }
        match k
            .gofer
            .lock()
            .await
            .getattr_path(&resolved, flags as u32 & AT_SYMLINK_NOFOLLOW != 0)
            .await
        {
            Ok(s) => s,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        }
    };
    let statx = statx_of_stat(&stat);
    // The requested mask is advisory; we report the basic set we can fill.
    // (mask is currently unused beyond validation — kept for the trace.)
    trace!("statx mask={mask:#x} -> BASIC_STATS");
    match child_mem::write(t.mem_pid(), out, &statx) {
        Ok(()) => Response::ReturnValue(0),
        Err(e) => Response::ReturnErrno(errno_of(&e)),
    }
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

/// What an fd refers to, for fid-based operations.
enum FdTarget {
    /// A Gofer fid to operate on.
    Fid(u32),
    /// A real host fd with the same number (stdio/pre-jump): CONTINUE.
    Real,
    /// A supervisor-owned host fd with a different number (`FdEntry::Tty`):
    /// the operation is performed on the host fd directly.
    HostFd(i32),
    /// An errno (EBADF for unknown fds, EINVAL for fd kinds that cannot
    /// take this operation — pipes, sockets, anon fds).
    Err(i32),
}

/// Resolve an fd to its Gofer fid, or decide it is a real fd / an error.
fn fid_of_entry(k: &Kernel, t: &Task, fd: u64) -> FdTarget {
    let _ = k;
    let fd = fd as u32 as i32;
    let files = t.proc_.files.lock().unwrap();
    match files.get(fd) {
        Some(FdEntry::File { file, .. }) | Some(FdEntry::Dir { file, .. }) => {
            FdTarget::Fid(file.fid)
        }
        Some(FdEntry::RealFd { .. }) => FdTarget::Real,
        // Stdio follows the identity rule only while fd == host_fd; a dup
        // of a stdio fd must be operated on through the stored host fd
        // (CONTINUE would hit a nonexistent real descriptor).
        Some(FdEntry::Stdio { host_fd }) => {
            if *host_fd == fd {
                FdTarget::Real
            } else {
                FdTarget::HostFd(*host_fd)
            }
        }
        Some(FdEntry::Tty { host_fd }) => FdTarget::HostFd(*host_fd),
        Some(_) => FdTarget::Err(errno::EINVAL),
        None => FdTarget::Err(errno::EBADF),
    }
}

/// Error channel for `stat_fd` (needs three outcomes, unlike `FdTarget`).
enum FdErr {
    Real,
    Errno(i32),
}

/// Stat one fd the way `fstat` does (reusing the handler's per-kind table),
/// returning the raw 144-byte `struct stat`.
async fn stat_fd(k: &Kernel, t: &Task, fd: i32) -> Result<Vec<u8>, FdErr> {
    // Classify under a scoped guard so the Gofer await holds no table lock.
    enum StatTarget {
        Fid(u32),
        Direct(Result<Vec<u8>, FdErr>),
    }
    let target = {
        let files = t.proc_.files.lock().unwrap();
        match files.get(fd) {
            Some(FdEntry::File { file, .. }) | Some(FdEntry::Dir { file, .. }) => {
                StatTarget::Fid(file.fid)
            }
            Some(FdEntry::Stdio { .. }) | Some(FdEntry::RealFd { .. }) => {
                StatTarget::Direct(Err(FdErr::Real))
            }
            // /dev/tty stats like the terminal it is (a character device).
            Some(FdEntry::Tty { .. }) => {
                StatTarget::Direct(Ok(crate::handlers::fake_stat(libc::S_IFCHR, 0)))
            }
            // Synthesized kinds: build the same fake stat fstat would produce.
            Some(FdEntry::Socket(_))
            | Some(FdEntry::UnixStream(_))
            | Some(FdEntry::UnixDatagram(_))
            | Some(FdEntry::UnixSocket(_)) => {
                StatTarget::Direct(Ok(crate::handlers::fake_stat(libc::S_IFSOCK, 0)))
            }
            Some(FdEntry::PipeRead { .. }) | Some(FdEntry::PipeWrite { .. }) => {
                StatTarget::Direct(Ok(crate::handlers::fake_stat(libc::S_IFIFO, 0)))
            }
            Some(FdEntry::MemFile(state)) => {
                let size = state.lock().unwrap().content.len() as u64;
                StatTarget::Direct(Ok(crate::handlers::fake_stat(libc::S_IFREG, size)))
            }
            Some(FdEntry::EventFd(_))
            | Some(FdEntry::TimerFd(_))
            | Some(FdEntry::SignalFd(_))
            | Some(FdEntry::EpollFd(_)) => {
                StatTarget::Direct(Ok(crate::handlers::fake_stat(libc::S_IFIFO, 0)))
            }
            // /dev/null and /dev/zero are character devices.
            Some(FdEntry::NullDev { .. }) => {
                StatTarget::Direct(Ok(crate::handlers::fake_stat(libc::S_IFCHR, 0)))
            }
            // Synthetic directories stat as directories.
            Some(FdEntry::SynthDir { .. }) => {
                StatTarget::Direct(Ok(crate::handlers::fake_stat(libc::S_IFDIR, 0)))
            }
            // tmpfs nodes stat from the inode.
            Some(FdEntry::TmpfsFile { node, .. }) | Some(FdEntry::TmpfsDir { node, .. }) => {
                StatTarget::Direct(Ok(crate::tmpfs::stat_of(node)))
            }
            None => StatTarget::Direct(Err(FdErr::Errno(errno::EBADF))),
        }
    };
    match target {
        StatTarget::Direct(result) => result,
        StatTarget::Fid(fid) => k
            .gofer
            .lock()
            .await
            .getattr_fid(fid)
            .await
            .map_err(|e| FdErr::Errno(errno_of(&e))),
    }
}

/// Both-fields-unchanged `fchownat` still validates the target exists and
/// is reachable — an O_PATH open is exactly that check (confinement-safe).
async fn access_check(k: &Kernel, resolved: &str, flags: u32) -> Result<(), i32> {
    let mut gofer = k.gofer.lock().await;
    let nofollow = if flags & AT_SYMLINK_NOFOLLOW != 0 {
        libc::O_NOFOLLOW as u32
    } else {
        0
    };
    let (fid, _qid) = gofer
        .lopen(resolved, O_PATH | nofollow, 0)
        .await
        .map_err(|e| errno_of(&e))?;
    let _ = gofer.clunk(fid).await;
    Ok(())
}

/// Build the 256-byte `struct statx` from the raw 144-byte `struct stat`.
///
/// Offsets per `linux/stat.h` / `asm/stat.h` on x86_64. `stx_btime` is left
/// zeroed and the mask excludes `STATX_BTIME`; `stx_attributes` is empty
/// with a zero mask (no attribute queries are supported).
fn statx_of_stat(stat: &[u8]) -> [u8; 256] {
    let u32_at = |o: usize| -> u32 {
        stat.get(o..o + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            .unwrap_or(0)
    };
    let u64_at = |o: usize| -> u64 {
        stat.get(o..o + 8)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
            .unwrap_or(0)
    };
    let i64_at = |o: usize| -> i64 { u64_at(o) as i64 };

    let mut out = [0u8; 256];

    const STATX_BASIC_STATS: u32 = 0x7ff; // TYPE..BLOCKS
    put32(&mut out, 0, STATX_BASIC_STATS); // stx_mask
    put32(&mut out, 4, u64_at(56) as u32); // stx_blksize = st_blksize
    // stx_attributes (8) stays 0.
    put32(&mut out, 16, u64_at(16) as u32); // stx_nlink
    put32(&mut out, 20, u32_at(28)); // stx_uid
    put32(&mut out, 24, u32_at(32)); // stx_gid
    put32(&mut out, 28, u32_at(24) & 0xffff); // stx_mode (u16 + pad)
    put64(&mut out, 32, u64_at(8)); // stx_ino
    put64(&mut out, 40, u64_at(48)); // stx_size
    put64(&mut out, 48, u64_at(64)); // stx_blocks
    // stx_attributes_mask (56) stays 0.
    // Timestamps: sec i64 + nsec u32 + pad.
    put64(&mut out, 64, i64_at(72) as u64); // stx_atime
    put32(&mut out, 72, u64_at(80) as u32);
    // stx_btime (80) unreported.
    put64(&mut out, 96, i64_at(104) as u64); // stx_ctime
    put32(&mut out, 104, u64_at(112) as u32);
    put64(&mut out, 112, i64_at(88) as u64); // stx_mtime
    put32(&mut out, 120, u64_at(96) as u32);
    let (rmaj, rmin) = dev_major_minor(u64_at(40));
    put32(&mut out, 128, rmaj); // stx_rdev_major
    put32(&mut out, 132, rmin);
    let (dmaj, dmin) = dev_major_minor(u64_at(0));
    put32(&mut out, 136, dmaj); // stx_dev_major
    put32(&mut out, 140, dmin);
    out
}

/// Little-endian u32 poke into the statx buffer.
fn put32(out: &mut [u8; 256], off: usize, v: u32) {
    out[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

/// Little-endian u64 poke into the statx buffer.
fn put64(out: &mut [u8; 256], off: usize, v: u64) {
    out[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// glibc's `gnu_dev_major`/`gnu_dev_minor` encoding.
fn dev_major_minor(dev: u64) -> (u32, u32) {
    let major = ((dev >> 8) & 0xfff) as u32 | ((dev >> 32) as u32 & !0xfff);
    let minor = (dev & 0xff) as u32 | ((dev >> 12) as u32 & !0xff);
    (major, minor)
}
