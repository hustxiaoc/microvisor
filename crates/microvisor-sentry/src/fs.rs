//! The virtual file system layer: the sandbox's fd table and path resolution.
//!
//! This is a first sketch of what gVisor's
//! [`pkg/sentry/fsimpl`](https://github.com/google/gvisor/tree/master/pkg/sentry/fsimpl)
//! does with far more machinery. Two ideas carry the stage:
//!
//! - **The fd table is ours.** A sandbox fd is just an index into this table;
//!   it names a Gofer fid (for files and directories), an inherited stdio fd,
//!   or one of the child's few real pre-jump fds. The kernel's fd table in
//!   the child is empty — there is nothing to leak.
//! - **Path resolution is ours.** The Sentry resolves `.`/`..`/cwd *virtually*
//!   and hands the Gofer one normalized root-relative path. Confinement does
//!   not depend on this normalization (the Gofer's `RESOLVE_IN_ROOT` enforces
//!   it independently); resolving here is about *semantics* — matching what
//!   the program expects `openat("a/./b")` to mean.
//!
//! Documented divergence: because we normalize `..` before the kernel expands
//! symlinks, `open("link/..")` resolves against the *link's location*, not
//! its target — stock Linux does the opposite. Fixing this requires
//! component-wise resolution with `Treadlink` at each step (gVisor's VFS
//! walks); it is scheduled with the full VFS work, not Stage 2. Confinement
//! is unaffected.

use std::collections::BTreeMap;

use microvisor_abi::errno;
use microvisor_abi::socket::SockAddrIn;
use microvisor_netstack::SocketHandle;

/// What kind of transport a socket fd carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SockKind {
    /// TCP (`SOCK_STREAM`).
    Tcp,
    /// UDP (`SOCK_DGRAM`).
    Udp,
}

/// The lifecycle state of a socket fd — the Sentry's own bookkeeping, since
/// smoltcp tracks protocol state but not *syscall-level* state (is this fd
/// a listener? was connect() started non-blocking?).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SockState {
    /// `socket()` returned; not yet bound or connected.
    Fresh,
    /// TCP: `bind()` recorded a port (0 = pick ephemeral at listen).
    Bound(u16),
    /// TCP: `listen()` done; accept()able.
    Listening,
    /// TCP: `connect()` started on a non-blocking socket, not yet complete.
    Connecting,
    /// TCP established; UDP: bound (and optionally peer-connected).
    Connected,
}

/// A socket fd's entry in the virtual fd table.
#[derive(Debug)]
pub struct SocketEntry {
    /// The smoltcp socket this fd refers to.
    pub handle: SocketHandle,
    /// TCP or UDP.
    pub kind: SockKind,
    /// Syscall-level lifecycle.
    pub state: SockState,
    /// UDP `connect()`ed peer (UDP connect is local bookkeeping only).
    pub peer: Option<SockAddrIn>,
    /// Pending `SO_ERROR` value (e.g. async connect refusal).
    pub pending_error: i32,
    /// `SOCK_NONBLOCK` was requested.
    pub nonblocking: bool,
}

/// What one sandbox fd refers to.
#[derive(Debug)]
pub enum FdEntry {
    /// Inherited stdio (0/1/2): serviced by the supervisor's identically
    /// numbered fd, as in Stage 1.
    Stdio {
        /// The supervisor-side fd (identical number).
        host_fd: i32,
    },
    /// A regular file living in the Gofer.
    File {
        /// The Gofer fid.
        fid: u32,
        /// Root-relative path it was opened with (for dirfd-relative `*at`).
        path: String,
        /// Current file offset (9P reads are positioned; we track the cursor).
        offset: u64,
    },
    /// A directory living in the Gofer.
    Dir {
        /// The Gofer fid.
        fid: u32,
        /// Root-relative path.
        path: String,
        /// `getdents64` resume cookie (the last `d_off` returned).
        offset: u64,
    },
    /// A socket living in the netstack (Stage 3).
    Socket(SocketEntry),
    /// One of the child's few *real* fds from before the jump (the
    /// notification fd). It must really close in the child, so `close` on
    /// it answers CONTINUE instead of clunking.
    RealFd {
        /// The fd number in the child.
        fd: i32,
    },
}

/// The sandbox's fd table plus its working directory.
#[derive(Debug)]
pub struct FsState {
    /// Sparse fd → entry map; fds are allocated lowest-free, like Linux.
    table: BTreeMap<i32, FdEntry>,
    /// Virtual current working directory, root-relative ("" = root).
    cwd: String,
}

impl FsState {
    /// A fresh table with stdio entries and the given real fds registered.
    pub fn new(real_fds: &[i32]) -> Self {
        let mut table = BTreeMap::new();
        for fd in 0..=2 {
            table.insert(fd, FdEntry::Stdio { host_fd: fd });
        }
        for &fd in real_fds {
            table.insert(fd, FdEntry::RealFd { fd });
        }
        Self {
            table,
            cwd: String::new(),
        }
    }

    /// Allocate the lowest free fd for `entry` (Linux semantics).
    pub fn install(&mut self, entry: FdEntry) -> i32 {
        let mut fd = 0;
        while self.table.contains_key(&fd) {
            fd += 1;
        }
        self.table.insert(fd, entry);
        fd
    }

    /// Look up an entry.
    pub fn get(&self, fd: i32) -> Option<&FdEntry> {
        self.table.get(&fd)
    }

    /// Look up an entry mutably.
    pub fn get_mut(&mut self, fd: i32) -> Option<&mut FdEntry> {
        self.table.get_mut(&fd)
    }

    /// Remove and return an entry (close(2)).
    pub fn remove(&mut self, fd: i32) -> Option<FdEntry> {
        self.table.remove(&fd)
    }

    /// The virtual cwd ("" = root).
    pub fn cwd(&self) -> &str {
        &self.cwd
    }

    /// Resolve `path` as used with `dirfd`, returning a normalized
    /// root-relative path ("" = the root itself).
    ///
    /// `dirfd` semantics (`man 2 openat`): absolute paths ignore `dirfd`;
    /// relative paths resolve against `AT_FDCWD` (the cwd) or the directory
    /// behind `dirfd`. Errors: `EBADF` (no such fd), `ENOTDIR` (fd is a file).
    pub fn resolve_at(&self, dirfd: i32, path: &str) -> Result<String, i32> {
        if path.starts_with('/') {
            return Ok(normalize(path));
        }
        let base: &str = if dirfd == microvisor_abi::AT_FDCWD {
            &self.cwd
        } else {
            match self.table.get(&dirfd) {
                Some(FdEntry::Dir { path, .. }) => path,
                Some(_) => return Err(errno::ENOTDIR),
                None => return Err(errno::EBADF),
            }
        };
        Ok(normalize(&format!("{base}/{path}")))
    }
}

/// Normalize an absolute-ish path to root-relative form: drop empty and `.`
/// components, resolve `..` by popping (a `..` at the root stays at the
/// root — Linux does the same at `/`).
pub fn normalize(path: &str) -> String {
    let mut comps: Vec<&str> = Vec::new();
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                comps.pop();
            }
            _ => comps.push(c),
        }
    }
    comps.join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_resolves_dots() {
        assert_eq!(normalize("/a/b/c"), "a/b/c");
        assert_eq!(normalize("/a/./b//c"), "a/b/c");
        assert_eq!(normalize("/a/b/../c"), "a/c");
        assert_eq!(normalize("/../../etc"), "etc"); // .. at root stays at root
        assert_eq!(normalize("/"), "");
    }

    #[test]
    fn resolve_at_honors_dirfd_and_cwd() {
        let mut fs = FsState::new(&[]);
        assert_eq!(fs.resolve_at(microvisor_abi::AT_FDCWD, "/etc/x").unwrap(), "etc/x");
        assert_eq!(fs.resolve_at(microvisor_abi::AT_FDCWD, "rel").unwrap(), "rel");
        let fd = fs.install(FdEntry::Dir {
            fid: 9,
            path: "var/log".into(),
            offset: 0,
        });
        assert_eq!(fs.resolve_at(fd, "syslog").unwrap(), "var/log/syslog");
        assert_eq!(fs.resolve_at(fd, "/abs").unwrap(), "abs");
        assert_eq!(fs.resolve_at(999, "x").unwrap_err(), errno::EBADF);
    }

    #[test]
    fn install_allocates_lowest_free() {
        let mut fs = FsState::new(&[]);
        let a = fs.install(FdEntry::Stdio { host_fd: 7 });
        assert_eq!(a, 3);
        fs.remove(1);
        let b = fs.install(FdEntry::Stdio { host_fd: 8 });
        assert_eq!(b, 1); // the freed slot is reused first
    }
}
