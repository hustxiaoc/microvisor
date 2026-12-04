//! The Gofer: Avisor's file-I/O proxy and the *only* component allowed
//! to touch the host file system on the sandbox's behalf.
//!
//! This is the architectural lesson of gVisor's gofer
//! ([`runsc/gofer`](https://github.com/google/gvisor/tree/master/runsc/gofer)):
//! **remove capability instead of adding checks.** The Sentry never opens
//! host files; it sends 9P messages here, and this process — small, auditable,
//! and holding exactly one capability (a directory fd for the sandbox root) —
//! executes them. A bug in syscall handling cannot read `/etc/shadow` from
//! the Sentry, because the Sentry has no way to reach it.
//!
//! ## Confinement: `openat2(RESOLVE_IN_ROOT)`
//!
//! Every path from the Sentry is root-relative. The Gofer resolves it with
//! `openat2(root_fd, path, { resolve: RESOLVE_IN_ROOT })`, the kernel's
//! container-grade confinement (the same mechanism container runtimes use):
//! absolute symlinks are re-rooted, `..` cannot escape above the root, and
//! magic links (`/proc/self/fd/...`) are refused. For operations without an
//! `openat2`-style API (`mkdirat`, `unlinkat`, `readlinkat`, `faccessat`), the
//! Gofer confines the *parent* directory with `openat2(O_PATH)` and then
//! operates on the basename — the standard capability-walking pattern.
//!
//! ## Known limitations (documented, accepted for Stage 2)
//!
//! - ~~The Gofer process itself is not further sandboxed~~ **Stage 10**: the
//!   Gofer now restricts itself with Landlock (`crate::landlock`) — the
//!   kernel enforces rootfs confinement even against a compromised Gofer.
//!   gVisor strips its gofer's mount namespace via the privileged `runsc`;
//!   Landlock is the rootless equivalent.
//! - One outstanding request at a time; the Sentry serializes transactions.
//! - `Rreaddir`/`Rgetattr` pass host ABI structures through verbatim (see
//!   `avisor_abi::p9` for the rationale).

pub mod landlock;
pub mod sandbox;

use std::collections::HashMap;
use std::io;
use std::os::unix::io::RawFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use avisor_abi::p9::{self, MSIZE, Qid, RMessage, TMessage, VERSION, decode_t, encode_r};

/// `RESOLVE_IN_ROOT` (`uapi/linux/openat2.h`): resolve absolute symlinks
/// against the dirfd and pin `..` beneath it. **0x10** — an earlier revision
/// of this file used 0x02, which is `RESOLVE_NO_MAGICLINKS`, silently
/// disabling root confinement; the escape tests in `tests/syscalls.rs`
/// caught it. The values:
/// NO_XDEV=0x01, NO_MAGICLINKS=0x02, NO_SYMLINKS=0x04, BENEATH=0x08,
/// IN_ROOT=0x10, CACHED=0x20.
const RESOLVE_IN_ROOT: u64 = 0x10;

/// `RESOLVE_NO_MAGICLINKS`: also refuse `/proc/*/fd`-style magic links —
/// defense in depth on top of IN_ROOT (a sandbox path should never name one,
/// and following one would leak host state).
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;

/// The resolve mask applied to every confined open.
const RESOLVE_MASK: u64 = RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS;

/// Mirror of `struct open_how` (`uapi/linux/openat2.h`).
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// A fid's binding: an open host file and its root-relative path (kept for
/// debugging/tracing).
struct FidEntry {
    file: std::fs::File,
    #[allow(dead_code)]
    path: String,
}

/// Confine the Gofer process to `root`, returning the root fd the 9P layer
/// resolves against. Tries Landlock first (kernel LSM), then the
/// user+mount namespace pivot_root; both failing is not fatal — the 9P
/// `RESOLVE_IN_ROOT` confinement remains the primary layer either way
/// (documented in `docs/design/security-boundary.md`). `read_only`
/// (Stage 16) asks each layer for a read-only view as well: Landlock grants
/// no write rights, the pivot remounts the root `MS_RDONLY`.
fn confine(root: &Path, read_only: bool) -> io::Result<RawFd> {
    use std::os::unix::ffi::OsStrExt;
    // Capture the real ids before any namespace work (see the uid
    // translation helpers above).
    REAL_UID.store(unsafe { libc::getuid() }, Ordering::Relaxed);
    REAL_GID.store(unsafe { libc::getgid() }, Ordering::Relaxed);
    let open_root = || -> io::Result<RawFd> {
        let c = std::ffi::CString::new(root.as_os_str().as_bytes())
            .map_err(|_| io::Error::other("root path contains NUL"))?;
        // SAFETY: `c` is a valid C string; O_PATH|O_DIRECTORY gives a
        // capability-style handle we can resolve against but not read.
        let fd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fd)
    };

    let plain = open_root()?;
    match landlock::restrict_to_root(plain, read_only) {
        Ok(true) => {
            log_line("Landlock active (rootfs-confined by the kernel LSM)");
            return Ok(plain);
        }
        Ok(false) => {}
        Err(e) => log_line(&format!("Landlock failed ({e}); trying namespace pivot")),
    }
    match sandbox::pivot_into(root, read_only) {
        Ok(fd) => {
            // SAFETY: the plain fd is superseded by the namespace root.
            unsafe { libc::close(plain) };
            NAMESPACED.store(true, Ordering::Relaxed);
            log_line("namespace-confined (user+mount ns, pivot_root)");
            Ok(fd)
        }
        Err(e) => {
            log_line(&format!(
                "namespace pivot failed ({e}); relying on 9P confinement only"
            ));
            Ok(plain)
        }
    }
}

/// Optional file destination for gofer log lines, installed by the Sentry's
/// `set_trace_file` (the CLI's `--trace-log`) before the Gofer process is
/// forked — the child inherits the handle. Opened `O_APPEND` so lines
/// interleave safely with the Sentry's own writes to the same file: the
/// kernel positions every write at the current end of file, so neither side
/// can overwrite the other's lines.
static LOG_FILE: std::sync::OnceLock<std::sync::Mutex<std::fs::File>> = std::sync::OnceLock::new();

/// Route gofer log lines to `path` (append mode; the Sentry's
/// `set_trace_file` already created/truncated it and calls this in turn).
pub fn set_log_file(path: &Path) -> io::Result<()> {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    LOG_FILE.set(std::sync::Mutex::new(file)).map_err(|_| {
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "gofer log file already installed",
        )
    })
}

/// Trace-style log line: to the installed log file if there is one,
/// otherwise to stderr, gated like the Sentry's on RUST_LOG.
fn log_line(msg: &str) {
    if let Some(sink) = LOG_FILE.get() {
        use std::io::Write;
        let mut guard = sink.lock().unwrap_or_else(|e| e.into_inner());
        let line = format!("avisor-gofer: {msg}\n");
        let _ = guard.write_all(line.as_bytes());
    } else if std::env::var("RUST_LOG")
        .map(|v| v.contains("trace") || v.contains("debug"))
        .unwrap_or(false)
    {
        eprintln!("avisor-gofer: {msg}");
    }
}

/// The Gofer's real ids, captured before any namespace setup, and whether
/// the namespace pivot is active. Stage 17 (rootless container): the guest
/// is presented as ROOT, so file ownership is translated at the 9P boundary
/// — files the real user owns appear as 0:0, and everything else (host-root
/// files, other users) appears as the overflow id 65534. Inside the user
/// namespace this is nearly free: the kernel already maps ns-0 ↔ real uid,
/// so the ns ids pass through as-is; without the namespace the Gofer
/// translates explicitly. chown accepts only virtual 0 (mapped back to what
/// the kernel will accept) — anything else is EPERM, exactly like rootless
/// podman chowning to an unmapped uid.
static REAL_UID: AtomicU32 = AtomicU32::new(0);
static REAL_GID: AtomicU32 = AtomicU32::new(0);
static NAMESPACED: AtomicBool = AtomicBool::new(false);

/// Translate a guest chown target uid/gid to what the host kernel accepts:
/// virtual 0 (root) becomes the id that IS the real user (ns 0 inside the
/// namespace, the real id outside it); -1 stays "unchanged"; any other
/// virtual id is unmapped in a rootless container — EPERM.
fn chown_target(id: u32, real: u32) -> io::Result<u32> {
    if id == u32::MAX {
        return Ok(id); // -1: leave unchanged
    }
    if id == 0 {
        return Ok(if NAMESPACED.load(Ordering::Relaxed) {
            0
        } else {
            real
        });
    }
    Err(io::Error::from_raw_os_error(libc::EPERM))
}

/// Translate a stat uid/gid for the guest's rootless view: the id that IS
/// the real user appears as 0 (the guest's root); every other id appears as
/// the overflow id 65534 (nobody) — honest for host-root files and other
/// users, which the guest cannot act as anyway.
fn stat_id(id: u32, real: u32) -> u32 {
    if NAMESPACED.load(Ordering::Relaxed) {
        // The namespace already did the work: ns 0 IS the real user, and
        // unmapped host ids already read as the overflow id.
        match id {
            0 => 0,
            _ => 65534,
        }
    } else {
        match id {
            id if id == real => 0,
            _ => 65534,
        }
    }
}

/// Rewrite st_uid/st_gid in a raw 144-byte x86_64 `struct stat` for the
/// guest's view (see [`stat_id`]).
fn translate_stat(stat: &mut [u8]) {
    if stat.len() < 36 {
        return;
    }
    let uid = u32::from_le_bytes(stat[28..32].try_into().unwrap());
    let gid = u32::from_le_bytes(stat[32..36].try_into().unwrap());
    let real_uid = REAL_UID.load(Ordering::Relaxed);
    let real_gid = REAL_GID.load(Ordering::Relaxed);
    stat[28..32].copy_from_slice(&stat_id(uid, real_uid).to_le_bytes());
    stat[32..36].copy_from_slice(&stat_id(gid, real_gid).to_le_bytes());
}

/// Serve 9P on `sock` until EOF (the Sentry closed its end / died), confined
/// to `root`. Runs in the dedicated Gofer process; never returns to the
/// caller's control flow (the caller `_exit`s afterwards). `read_only`
/// (Stage 16) makes the Gofer refuse every mutating request with EROFS and
/// asks each confinement layer for a read-only view as well — the
/// kernel-enforced copy of the Sentry's own EROFS checks.
pub fn serve(sock: RawFd, root: &Path, read_only: bool) -> io::Result<()> {
    READ_ONLY.store(read_only, Ordering::Relaxed);
    // Stage 10: confine the Gofer itself before serving. Preference order:
    // 1. Landlock (kernel LSM — cheapest, but not compiled everywhere);
    // 2. user+mount namespace pivot_root (rootless, widely available);
    // 3. plain 9P confinement only (logged, documented).
    let root_fd = confine(root, read_only)?;

    let mut fids: HashMap<u32, FidEntry> = HashMap::new();
    loop {
        let Some((msg_type, tag, body)) = read_frame(sock)? else {
            return Ok(()); // EOF: the Sentry is gone; exit quietly.
        };
        let response = match decode_t(msg_type, &body) {
            Ok(msg) => handle(msg, root_fd, &mut fids),
            Err(_) => RMessage::LError {
                errno: avisor_abi::errno::EINVAL as u32,
            },
        };
        write_all(sock, &encode_r(tag, &response))?;
    }
}

/// Stage 16: whether this Gofer serves a read-only root. A static like
/// NAMESPACED — one Gofer serves exactly one container.
static READ_ONLY: AtomicBool = AtomicBool::new(false);

/// Is this request mutating? Stage 16's read-only guard rejects these with
/// EROFS before they reach the host fs. Lopen counts when its flags ask for
/// write access or creation; Fsync does not (syncing a read-only view is a
/// harmless no-op, matching a real ro mount).
fn mutating(msg: &TMessage) -> bool {
    match msg {
        TMessage::Write { .. }
        | TMessage::Mkdir { .. }
        | TMessage::Unlinkat { .. }
        | TMessage::Symlink { .. }
        | TMessage::Setattr { .. }
        | TMessage::SetattrPath { .. }
        | TMessage::Rename { .. }
        | TMessage::Link { .. } => true,
        TMessage::Lopen { flags, .. } => {
            let write_bits =
                (libc::O_WRONLY | libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC | libc::O_APPEND)
                    as u32;
            flags & write_bits != 0
        }
        _ => false,
    }
}

/// Dispatch one decoded request. Errors become `Rlerror` with the host errno
/// — the Sentry passes it straight back to the sandbox, preserving real
/// Linux error semantics.
fn handle(msg: TMessage, root_fd: RawFd, fids: &mut HashMap<u32, FidEntry>) -> RMessage {
    // Stage 16: a read-only container refuses mutation at the protocol
    // boundary too — even a Sentry bug cannot make this Gofer write.
    if READ_ONLY.load(Ordering::Relaxed) && mutating(&msg) {
        return RMessage::LError {
            errno: avisor_abi::errno::EROFS as u32,
        };
    }
    match dispatch(msg, root_fd, fids) {
        Ok(r) => r,
        Err(e) => RMessage::LError {
            // io::Errors without an OS errno shouldn't occur here; EIO is
            // the honest fallback.
            errno: e.raw_os_error().unwrap_or(libc::EIO) as u32,
        },
    }
}

fn dispatch(
    msg: TMessage,
    root_fd: RawFd,
    fids: &mut HashMap<u32, FidEntry>,
) -> io::Result<RMessage> {
    match msg {
        TMessage::Version { msize, version } => {
            if version != VERSION {
                return Err(io::Error::from_raw_os_error(libc::EPROTONOSUPPORT));
            }
            Ok(RMessage::Version {
                msize: msize.min(MSIZE),
                version: VERSION.into(),
            })
        }

        TMessage::Attach { fid } => {
            fids.insert(
                fid,
                FidEntry {
                    file: open_confined(
                        root_fd,
                        ".",
                        libc::O_PATH as u64 | libc::O_DIRECTORY as u64,
                        0,
                    )?,
                    path: String::new(),
                },
            );
            Ok(RMessage::Attach {
                qid: Qid {
                    qtype: 0x80, // QTDIR
                    version: 0,
                    path: 0,
                },
            })
        }

        TMessage::Lopen {
            fid,
            path,
            flags,
            mode,
        } => {
            // The sandbox's O_* flags pass straight through: openat2 applies
            // the same semantics, and RESOLVE_IN_ROOT supplies confinement.
            let file = open_confined(root_fd, &path, flags as u64, mode as u64)?;
            let stat = fstat_of(&file)?;
            let qtype = if stat.st_mode & libc::S_IFMT == libc::S_IFDIR {
                0x80
            } else {
                0
            };
            fids.insert(
                fid,
                FidEntry {
                    file,
                    path: path.clone(),
                },
            );
            Ok(RMessage::Lopen {
                qid: Qid {
                    qtype,
                    version: 0,
                    path: stat.st_ino,
                },
                // Usable payload per message: msize minus framing overhead.
                iounit: MSIZE - 64,
            })
        }

        TMessage::Read { fid, offset, count } => {
            let entry = fid_entry(fids, fid)?;
            let mut buf = vec![0u8; count.min(MSIZE - 64) as usize];
            // SAFETY: `buf` is valid for its length; pread does not change
            // the file's implicit offset, so concurrent fids stay independent.
            let n = unsafe {
                libc::pread(
                    fd_of(&entry.file),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    offset as libc::off_t,
                )
            };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            buf.truncate(n as usize);
            Ok(RMessage::Read { data: buf })
        }

        TMessage::Write { fid, offset, data } => {
            let entry = fid_entry(fids, fid)?;
            // SAFETY: `data` is valid for its length.
            let n = unsafe {
                libc::pwrite(
                    fd_of(&entry.file),
                    data.as_ptr().cast(),
                    data.len(),
                    offset as libc::off_t,
                )
            };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(RMessage::Write { count: n as u32 })
        }

        TMessage::Clunk { fid } => {
            // Dropping the entry closes the host fd.
            fids.remove(&fid);
            Ok(RMessage::Clunk)
        }

        TMessage::Getattr {
            fid,
            path,
            nofollow,
        } => {
            let stat = if path.is_empty() {
                fstat_of(&fid_entry(fids, fid)?.file)?
            } else {
                // Confined stat-by-path: open with O_PATH (+O_NOFOLLOW for
                // lstat semantics), fstat the handle, let it drop.
                let mut flags = libc::O_PATH as u64;
                if nofollow {
                    flags |= libc::O_NOFOLLOW as u64;
                }
                let f = open_confined(root_fd, &path, flags, 0)?;
                fstat_of(&f)?
            };
            // Pass the raw x86_64 struct stat through (see p9 module docs),
            // with uids translated for the namespace (see translate_stat).
            // SAFETY: reading `size_of::<stat>` bytes of a valid stat.
            let mut bytes = unsafe {
                std::slice::from_raw_parts(
                    &stat as *const libc::stat as *const u8,
                    size_of::<libc::stat>(),
                )
            }
            .to_vec();
            translate_stat(&mut bytes);
            Ok(RMessage::Getattr { stat: bytes })
        }

        TMessage::Statfs { fid, path } => {
            // Linux statfs(2) reports the filesystem containing a pathname
            // or open file. Resolve pathname requests through the same
            // confined O_PATH capability used by getattr so the Sentry
            // never needs host filesystem access of its own.
            let file = if path.is_empty() {
                None
            } else {
                Some(open_confined(root_fd, &path, libc::O_PATH as u64, 0)?)
            };
            let fd = match file.as_ref() {
                Some(file) => fd_of(file),
                None => fd_of(&fid_entry(fids, fid)?.file),
            };
            // SAFETY: `statfs` is a valid writable out-buffer and `fd`
            // names the live confined O_PATH handle or Gofer fid selected
            // above. fstatfs does not mutate the referenced file.
            let mut statfs = unsafe { std::mem::zeroed::<libc::statfs>() };
            // SAFETY: the buffer and descriptor satisfy the invariants
            // stated above.
            if unsafe { libc::fstatfs(fd, &mut statfs) } != 0 {
                return Err(io::Error::last_os_error());
            }
            // The ABI protocol intentionally carries the native Linux
            // x86_64 structure verbatim, matching its existing stat
            // passthrough. Both processes target the same host ABI.
            // SAFETY: `statfs` is fully initialized and remains alive while
            // its complete object representation is copied into the Vec.
            let bytes = unsafe {
                std::slice::from_raw_parts(
                    &statfs as *const libc::statfs as *const u8,
                    size_of::<libc::statfs>(),
                )
            }
            .to_vec();
            Ok(RMessage::Statfs { statfs: bytes })
        }

        TMessage::Readdir { fid, offset, count } => {
            let entry = fid_entry(fids, fid)?;
            let fd = fd_of(&entry.file);
            // Seek to the resume cookie (0 = start of directory). lseek on a
            // directory fd positions the getdents cursor.
            // SAFETY: fd is an open directory.
            if unsafe { libc::lseek(fd, offset as libc::off_t, libc::SEEK_SET) } < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut buf = vec![0u8; count.min(MSIZE - 64) as usize];
            // SAFETY: buf valid for its length.
            let n = unsafe { libc::syscall(libc::SYS_getdents64, fd, buf.as_mut_ptr(), buf.len()) };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            buf.truncate(n as usize);
            Ok(RMessage::Readdir { data: buf })
        }

        TMessage::Readlink { path } => {
            // O_PATH|O_NOFOLLOW pins the link itself; readlinkat(fd, "")
            // reads the link without ever following it.
            let f = open_confined(
                root_fd,
                &path,
                libc::O_PATH as u64 | libc::O_NOFOLLOW as u64,
                0,
            )?;
            let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
            // SAFETY: `f` owns a live O_PATH descriptor and `stat` points to
            // writable storage large enough for one host `struct stat`.
            if unsafe { libc::fstat(fd_of(&f), stat.as_mut_ptr()) } < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: a successful fstat initialized the complete structure.
            let stat = unsafe { stat.assume_init() };
            if stat.st_mode & libc::S_IFMT != libc::S_IFLNK {
                // Linux pathname readlink(2) returns EINVAL when the path
                // exists but is not a symlink. Empty-path readlinkat on an
                // O_PATH descriptor instead returns ENOENT on some kernels;
                // translating here preserves the guest-visible pathname ABI.
                return Err(io::Error::from_raw_os_error(libc::EINVAL));
            }
            let mut buf = vec![0u8; 4096];
            // SAFETY: buf valid; AT_EMPTY_PATH makes the fd the target.
            let n = unsafe {
                libc::readlinkat(fd_of(&f), c"".as_ptr(), buf.as_mut_ptr().cast(), buf.len())
            };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            buf.truncate(n as usize);
            let target =
                String::from_utf8(buf).map_err(|_| io::Error::other("non-UTF8 symlink target"))?;
            Ok(RMessage::Readlink { target })
        }

        TMessage::Access { path, mode } => {
            let f = open_confined(root_fd, &path, libc::O_PATH as u64, 0)?;
            // faccessat2 with AT_EMPTY_PATH checks permissions on the pinned
            // object; O_PATH fds are accepted for exactly this pattern.
            // SAFETY: fd is a live O_PATH handle.
            let ret = unsafe {
                libc::syscall(
                    libc::SYS_faccessat2,
                    fd_of(&f),
                    c"".as_ptr(),
                    mode as i32,
                    avisor_abi::AT_EMPTY_PATH as i32,
                )
            };
            if ret < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(RMessage::Access)
        }

        TMessage::Mkdir { path, mode } => {
            let (parent, base) = split_parent(&path);
            let pfd = open_parent(root_fd, parent)?;
            // SAFETY: pfd is a confined directory handle; base has no slashes.
            let ret = unsafe { libc::mkdirat(fd_of(&pfd), base.as_ptr(), mode as libc::mode_t) };
            if ret < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(RMessage::Mkdir)
        }

        TMessage::Unlinkat { path, flags } => {
            let (parent, base) = split_parent(&path);
            let pfd = open_parent(root_fd, parent)?;
            // SAFETY: as above; flags carries AT_REMOVEDIR or 0.
            let ret = unsafe { libc::unlinkat(fd_of(&pfd), base.as_ptr(), flags as i32) };
            if ret < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(RMessage::Unlinkat)
        }

        TMessage::Symlink { target, path } => {
            let (parent, base) = split_parent(&path);
            let pfd = open_parent(root_fd, parent)?;
            let ctarget = std::ffi::CString::new(target)
                .map_err(|_| io::Error::other("symlink target contains NUL"))?;
            // SAFETY: pfd is a confined directory handle; base has no slashes;
            // ctarget is a valid C string. The target is stored verbatim.
            let ret = unsafe { libc::symlinkat(ctarget.as_ptr(), fd_of(&pfd), base.as_ptr()) };
            if ret < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(RMessage::Symlink)
        }

        TMessage::Setattr {
            fid,
            mask,
            mode,
            uid,
            gid,
            size,
            atime_sec,
            atime_nsec,
            mtime_sec,
            mtime_nsec,
        } => {
            let entry = fid_entry(fids, fid)?;
            let fd = fd_of(&entry.file);
            // Each selected field maps to one host syscall on the pinned fd.
            // These are the real-fd forms: the Sentry's fid-based callers
            // (fchmod/fchown/ftruncate on an I/O fd) always hold a real fd —
            // O_PATH-pinned mode changes are impossible before kernel 6.6,
            // so path-based callers use `SetattrPath` instead.
            // SAFETY: fd is a live handle owned by the fid table.
            if mask & avisor_abi::p9::SETATTR_MODE != 0 {
                // fchmod rejects O_PATH descriptors. Linux 6.6 added
                // fchmodat2(AT_EMPTY_PATH), which changes the pinned inode
                // without re-resolving a potentially renamed pathname.
                // Older hosts use the still-confined saved path fallback.
                // SAFETY: fd is live, the empty C string is valid, and
                // AT_EMPTY_PATH explicitly selects fd rather than a path.
                let ret = unsafe { libc::fchmod(fd, mode as libc::mode_t) };
                if ret < 0 {
                    let empty = c"";
                    // SAFETY: SYS_fchmodat2 receives the same live fd and
                    // valid empty string described above.
                    let empty_ret = unsafe {
                        libc::syscall(
                            libc::SYS_fchmodat2,
                            fd,
                            empty.as_ptr(),
                            mode as libc::mode_t,
                            avisor_abi::AT_EMPTY_PATH,
                        )
                    };
                    if empty_ret < 0 {
                        let empty_error = io::Error::last_os_error();
                        if !matches!(
                            empty_error.raw_os_error(),
                            Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP | libc::EBADF)
                        ) {
                            return Err(empty_error);
                        }
                        let (parent, base) = split_parent(&entry.path);
                        let parent_fd = open_parent(root_fd, parent)?;
                        // SAFETY: parent_fd is confined beneath the root and
                        // base is a single NUL-terminated component.
                        if unsafe {
                            libc::fchmodat(
                                fd_of(&parent_fd),
                                base.as_ptr(),
                                mode as libc::mode_t,
                                0,
                            )
                        } < 0
                        {
                            return Err(io::Error::last_os_error());
                        }
                    }
                }
            }
            if mask & (avisor_abi::p9::SETATTR_UID | avisor_abi::p9::SETATTR_GID) != 0 {
                let uid = if mask & avisor_abi::p9::SETATTR_UID != 0 {
                    chown_target(uid, REAL_UID.load(Ordering::Relaxed))?
                } else {
                    u32::MAX
                };
                let gid = if mask & avisor_abi::p9::SETATTR_GID != 0 {
                    chown_target(gid, REAL_GID.load(Ordering::Relaxed))?
                } else {
                    u32::MAX
                };
                // uid/gid of -1 (u32::MAX) leave the field unchanged.
                if unsafe { libc::fchown(fd, uid, gid) } < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            if mask & avisor_abi::p9::SETATTR_SIZE != 0
                && unsafe { libc::ftruncate(fd, size as libc::off_t) } < 0
            {
                return Err(io::Error::last_os_error());
            }
            if mask & (avisor_abi::p9::SETATTR_ATIME | avisor_abi::p9::SETATTR_MTIME) != 0 {
                let omit = libc::timespec {
                    tv_sec: 0,
                    tv_nsec: libc::UTIME_OMIT,
                };
                let mut times = [omit; 2];
                if mask & avisor_abi::p9::SETATTR_ATIME != 0 {
                    times[0] = libc::timespec {
                        tv_sec: atime_sec,
                        tv_nsec: atime_nsec,
                    };
                }
                if mask & avisor_abi::p9::SETATTR_MTIME != 0 {
                    times[1] = libc::timespec {
                        tv_sec: mtime_sec,
                        tv_nsec: mtime_nsec,
                    };
                }
                let empty = c"";
                // SAFETY: fd is a live fid handle, the empty path is valid,
                // AT_EMPTY_PATH selects the pinned inode, and `times` has
                // exactly the two elements required by utimensat(2).
                if unsafe {
                    libc::utimensat(
                        fd,
                        empty.as_ptr(),
                        times.as_ptr(),
                        avisor_abi::AT_EMPTY_PATH as i32,
                    )
                } < 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(RMessage::Setattr)
        }

        TMessage::SetattrPath {
            path,
            nofollow,
            mask,
            mode,
            uid,
            gid,
            size,
            atime_sec,
            atime_nsec,
            mtime_sec,
            mtime_nsec,
        } => {
            let nl = nofollow != 0;
            // Mode/ownership: open the parent confined and apply the change
            // by name. `nofollow` selects AT_SYMLINK_NOFOLLOW (lchmod on a
            // symlink fails EOPNOTSUPP, exactly like Linux's lchmod).
            if mask & avisor_abi::p9::SETATTR_MODE != 0
                || mask & (avisor_abi::p9::SETATTR_UID | avisor_abi::p9::SETATTR_GID) != 0
            {
                let (parent, base) = split_parent(&path);
                let pfd = open_parent(root_fd, parent)?;
                let at_flags = if nl {
                    avisor_abi::AT_SYMLINK_NOFOLLOW
                } else {
                    0
                } as i32;
                // SAFETY: pfd is a confined directory handle; base has no slashes.
                if mask & avisor_abi::p9::SETATTR_MODE != 0 {
                    let ret = unsafe {
                        libc::fchmodat(fd_of(&pfd), base.as_ptr(), mode as libc::mode_t, at_flags)
                    };
                    if ret < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                if mask & (avisor_abi::p9::SETATTR_UID | avisor_abi::p9::SETATTR_GID) != 0 {
                    let uid = if mask & avisor_abi::p9::SETATTR_UID != 0 {
                        chown_target(uid, REAL_UID.load(Ordering::Relaxed))?
                    } else {
                        u32::MAX
                    };
                    let gid = if mask & avisor_abi::p9::SETATTR_GID != 0 {
                        chown_target(gid, REAL_GID.load(Ordering::Relaxed))?
                    } else {
                        u32::MAX
                    };
                    // SAFETY: as above; -1 fields leave the ownership unchanged.
                    let ret =
                        unsafe { libc::fchownat(fd_of(&pfd), base.as_ptr(), uid, gid, at_flags) };
                    if ret < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
            }
            // Size: ftruncate needs a writable handle to the object itself
            // (open follows the final symlink — truncate semantics).
            if mask & avisor_abi::p9::SETATTR_SIZE != 0 {
                let f = open_confined(root_fd, &path, libc::O_WRONLY as u64, 0)?;
                // SAFETY: the open is O_WRONLY, so ftruncate is well-defined.
                if unsafe { libc::ftruncate(fd_of(&f), size as libc::off_t) } < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            if mask & (avisor_abi::p9::SETATTR_ATIME | avisor_abi::p9::SETATTR_MTIME) != 0 {
                let (parent, base) = split_parent(&path);
                let pfd = open_parent(root_fd, parent)?;
                let omit = libc::timespec {
                    tv_sec: 0,
                    tv_nsec: libc::UTIME_OMIT,
                };
                let mut times = [omit; 2];
                if mask & avisor_abi::p9::SETATTR_ATIME != 0 {
                    times[0] = libc::timespec {
                        tv_sec: atime_sec,
                        tv_nsec: atime_nsec,
                    };
                }
                if mask & avisor_abi::p9::SETATTR_MTIME != 0 {
                    times[1] = libc::timespec {
                        tv_sec: mtime_sec,
                        tv_nsec: mtime_nsec,
                    };
                }
                let flags = if nl {
                    avisor_abi::AT_SYMLINK_NOFOLLOW as i32
                } else {
                    0
                };
                // SAFETY: `pfd` confines lookup beneath the Gofer root,
                // `base` is a NUL-terminated single component, and `times`
                // contains exactly the two timespec values required.
                if unsafe { libc::utimensat(fd_of(&pfd), base.as_ptr(), times.as_ptr(), flags) } < 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(RMessage::SetattrPath)
        }

        TMessage::Fsync { fid, datasync } => {
            let entry = fid_entry(fids, fid)?;
            let fd = fd_of(&entry.file);
            // SAFETY: fd is a live handle owned by the fid table.
            let ret = if datasync != 0 {
                unsafe { libc::fdatasync(fd) }
            } else {
                unsafe { libc::fsync(fd) }
            };
            if ret < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(RMessage::Fsync)
        }

        TMessage::Rename { old, new, flags } => {
            let (oparent, obase) = split_parent(&old);
            let (nparent, nbase) = split_parent(&new);
            let opfd = open_parent(root_fd, oparent)?;
            let npfd = open_parent(root_fd, nparent)?;
            // renameat2 applies the same flag semantics as the guest asked
            // (RENAME_NOREPLACE/EXCHANGE/...); unsupported flags surface as
            // EINVAL from the host, exactly like a native sandbox run.
            // SAFETY: both parent handles are confined; bases have no slashes.
            let ret = unsafe {
                libc::syscall(
                    libc::SYS_renameat2,
                    fd_of(&opfd),
                    obase.as_ptr(),
                    fd_of(&npfd),
                    nbase.as_ptr(),
                    flags as i32,
                )
            };
            if ret < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(RMessage::Rename)
        }

        TMessage::Link { old, new } => {
            let (oparent, obase) = split_parent(&old);
            let (nparent, nbase) = split_parent(&new);
            let opfd = open_parent(root_fd, oparent)?;
            let npfd = open_parent(root_fd, nparent)?;
            // SAFETY: both parent handles are confined; bases have no
            // slashes. linkat never follows the existing path's final
            // symlink unless AT_SYMLINK_FOLLOW is passed — we pass 0,
            // matching linkat(2) defaults.
            let ret = unsafe {
                libc::linkat(
                    fd_of(&opfd),
                    obase.as_ptr(),
                    fd_of(&npfd),
                    nbase.as_ptr(),
                    0,
                )
            };
            if ret < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(RMessage::Link)
        }
    }
}

// ---------------------------------------------------------------------------
// Confinement helpers
// ---------------------------------------------------------------------------

/// Open `path` (root-relative; empty means the root itself) confined to
/// `root_fd` via `openat2(RESOLVE_IN_ROOT)`.
fn open_confined(root_fd: RawFd, path: &str, flags: u64, mode: u64) -> io::Result<std::fs::File> {
    use std::os::unix::io::FromRawFd;
    // openat2 treats "" as ENOENT; "." is the root itself.
    let path = if path.is_empty() { "." } else { path };
    let c = std::ffi::CString::new(path).map_err(|_| io::Error::other("path contains NUL"))?;
    let how = OpenHow {
        flags,
        mode,
        resolve: RESOLVE_MASK,
    };
    // SAFETY: `c` is a valid C string; `how` is a valid open_how of the
    // stated size; the returned fd (on success) is owned by the new File.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root_fd,
            c.as_ptr(),
            &how as *const OpenHow,
            size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a freshly opened, owned fd (libc::syscall returns the
    // raw c_long; it is a valid fd after the < 0 check).
    Ok(unsafe { std::fs::File::from_raw_fd(fd as i32) })
}

/// Split a root-relative path into (parent, basename) for the
/// confine-the-parent pattern. Basename is NUL-terminated for the `*at` calls.
fn split_parent(path: &str) -> (&str, std::ffi::CString) {
    let (parent, base) = match path.rfind('/') {
        Some(i) => (&path[..i], &path[i + 1..]),
        None => ("", path),
    };
    // A NUL in the path is impossible (Sentry paths come from C strings);
    // an empty basename (path was "" or ended in /) fails at the syscall.
    let base = std::ffi::CString::new(base).unwrap_or_default();
    (parent, base)
}

/// Open the parent directory of an operation, confined.
fn open_parent(root_fd: RawFd, parent: &str) -> io::Result<std::fs::File> {
    open_confined(
        root_fd,
        if parent.is_empty() { "." } else { parent },
        libc::O_PATH as u64 | libc::O_DIRECTORY as u64,
        0,
    )
}

/// Borrow the entry for `fid`, or EBADF.
fn fid_entry(fids: &mut HashMap<u32, FidEntry>, fid: u32) -> io::Result<&mut FidEntry> {
    fids.get_mut(&fid)
        .ok_or_else(|| io::Error::from_raw_os_error(libc::EBADF))
}

/// The raw fd of an open file.
fn fd_of(file: &std::fs::File) -> RawFd {
    use std::os::unix::io::AsRawFd;
    file.as_raw_fd()
}

/// fstat helper returning the raw struct.
fn fstat_of(file: &std::fs::File) -> io::Result<libc::stat> {
    use std::os::unix::io::AsRawFd;
    // SAFETY: zeroed stat is a valid out-buffer.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: live fd, valid out-pointer.
    if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(st)
}

// ---------------------------------------------------------------------------
// Framing I/O
// ---------------------------------------------------------------------------

/// Read one frame; `Ok(None)` on clean EOF at a frame boundary.
///
/// `ECONNRESET` is treated as EOF: when the Sentry goes away, the kernel may
/// report the dead peer as a reset instead of a clean EOF (a close with any
/// in-flight byte in the receive queue sends RST on unix stream sockets).
/// Either way the meaning for us is identical — the Sentry is gone, exit.
fn read_frame(sock: RawFd) -> io::Result<Option<(u8, u16, Vec<u8>)>> {
    let mut header = [0u8; 4];
    let mut got = 0;
    while got < 4 {
        // SAFETY: header[got..] is valid writable memory.
        let n = unsafe { libc::read(sock, header[got..].as_mut_ptr().cast(), 4 - got) };
        if n == 0 {
            return Ok(None); // EOF
        }
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if e.raw_os_error() == Some(libc::ECONNRESET) {
                return Ok(None); // peer died; same as EOF (see doc comment)
            }
            return Err(e);
        }
        got += n as usize;
    }
    let size = u32::from_le_bytes(header) as usize;
    if !(p9::HEADER_LEN..=MSIZE as usize).contains(&size) {
        return Err(io::Error::other(format!("bad 9P frame size {size}")));
    }
    let mut frame = vec![0u8; size];
    frame[..4].copy_from_slice(&header);
    read_exact(sock, &mut frame[4..])?;
    let (t, tag, _) = p9::unframe(&frame).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(Some((t, tag, frame[p9::HEADER_LEN..].to_vec())))
}

/// Read exactly `buf.len()` bytes.
fn read_exact(sock: RawFd, buf: &mut [u8]) -> io::Result<()> {
    let mut got = 0;
    while got < buf.len() {
        // SAFETY: buf[got..] is valid writable memory.
        let n = unsafe { libc::read(sock, buf[got..].as_mut_ptr().cast(), buf.len() - got) };
        if n == 0 {
            return Err(io::Error::other("9P connection closed mid-frame"));
        }
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        got += n as usize;
    }
    Ok(())
}

/// Write all of `buf`.
fn write_all(sock: RawFd, buf: &[u8]) -> io::Result<()> {
    let mut put = 0;
    while put < buf.len() {
        // SAFETY: buf[put..] is valid readable memory.
        let n = unsafe { libc::write(sock, buf[put..].as_ptr().cast(), buf.len() - put) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        put += n as usize;
    }
    Ok(())
}
