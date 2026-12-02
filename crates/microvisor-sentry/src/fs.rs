//! The virtual file descriptor table.
//!
//! This is a first sketch of what gVisor's
//! [`pkg/sentry/fsimpl`](https://github.com/google/gvisor/tree/master/pkg/sentry/fsimpl)
//! does with far more machinery. The Stage 4 ideas:
//!
//! - **The fd table is ours.** A sandbox fd is just an index into this table;
//!   it names a Gofer fid (for files and directories), an inherited stdio fd,
//!   one of the child's few real pre-jump fds, or one of the Sentry-side
//!   pollable objects (pipe, eventfd, timerfd, signalfd, epoll, synthetic
//!   /proc files). The kernel's fd table in the child is empty — there is
//!   nothing to leak.
//! - **Open-file-description semantics.** `dup`/`fork` copy table *slots*;
//!   slot state that Linux keeps in `struct file` (the file offset, the
//!   `O_APPEND`/`O_NONBLOCK` status flags, the close-on-exec bit) either
//!   lives in the slot or in an `Arc<Mutex<_>>` shared by the copies,
//!   matching what fork'd children and dup'd fds observe.
//! - **Path resolution is ours.** The Sentry resolves `.`/`..`/cwd *virtually*
//!   and hands the Gofer one normalized root-relative path. Confinement does
//!   not depend on this normalization (the Gofer's `RESOLVE_IN_ROOT` enforces
//!   it independently); resolving here is about *semantics* — matching what
//!   the program expects `openat("a/./b")` to mean.
//!
//! Documented divergences (carried from Stage 2, plus Stage 4):
//! - `open("link/..")` resolves against the *link's location*, not its
//!   target — full component-wise walking arrives with the real VFS.
//! - `CLONE_FILES` sharing is modeled at process granularity (see
//!   `crate::task`). Gofer fids are reference counted so closing one copy
//!   does not clunk the fid while another process still uses it.
//! - `CLONE_FS` (shared cwd without shared files) copies the cwd value
//!   instead of sharing it.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use microvisor_abi::errno;
use microvisor_abi::signal::SigSet;
use microvisor_abi::socket::SockAddrIn;
use microvisor_netstack::SocketHandle;

/// Pipe buffer capacity (Linux default is 64 KiB).
pub const PIPE_CAPACITY: usize = 64 * 1024;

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
#[derive(Debug, Clone)]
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

/// The byte queue shared by both open descriptions of a pipe(2).
#[derive(Debug)]
pub struct PipeState {
    /// Buffered bytes not yet read.
    pub buf: VecDeque<u8>,
    /// Whether any read end is still open.
    pub read_open: bool,
    /// Whether any write end is still open.
    pub write_open: bool,
}

/// One open description for a pipe(2) endpoint. Dup and fork share this
/// handle; EOF or EPIPE is possible only when the opposite end is dropped.
#[derive(Debug)]
pub struct PipeEnd {
    /// Shared queue, also held by the opposite endpoint.
    pub queue: Arc<Mutex<PipeState>>,
    reader: bool,
}

impl PipeEnd {
    /// Create a pipe(2) with an empty queue, returning its read and write ends.
    pub fn pair() -> (Arc<Self>, Arc<Self>) {
        let queue = Arc::new(Mutex::new(PipeState {
            buf: VecDeque::new(),
            read_open: true,
            write_open: true,
        }));
        (
            Arc::new(Self { queue: Arc::clone(&queue), reader: true }),
            Arc::new(Self { queue, reader: false }),
        )
    }
}

impl Drop for PipeEnd {
    fn drop(&mut self) {
        let mut queue = self.queue.lock().unwrap();
        if self.reader {
            queue.read_open = false;
        } else {
            queue.write_open = false;
        }
    }
}

/// An `eventfd2` counter. `Arc`-shared by dup/fork copies like Linux's
/// `struct file` for eventfd.
#[derive(Debug)]
pub struct EventFdState {
    /// The counter value.
    pub counter: u64,
    /// `EFD_SEMAPHORE` read semantics.
    pub semaphore: bool,
    /// Writes of a value that would overflow block (or `EAGAIN`).
    pub max: u64,
}

/// When a timerfd next fires.
#[derive(Debug, Clone, Copy)]
pub enum Expiry {
    /// `CLOCK_MONOTONIC`-family deadline.
    Mono(Instant),
    /// `CLOCK_REALTIME`-family deadline.
    Real(std::time::SystemTime),
}

impl Expiry {
    /// Whether the deadline has passed, and by how much.
    fn due(&self) -> Option<Duration> {
        match self {
            Expiry::Mono(t) => Instant::now().checked_duration_since(*t),
            Expiry::Real(t) => std::time::SystemTime::now().duration_since(*t).ok(),
        }
    }
}

/// A `timerfd_create` timer. Expirations accumulate lazily: read/poll call
/// [`TimerFdState::fire_due`], which advances `next` across elapsed periods
/// and counts them — no background thread.
#[derive(Debug)]
pub struct TimerFdState {
    /// The clock this timer is based on.
    pub clockid: i32,
    /// Reload interval (`None` = one-shot).
    pub interval: Option<Duration>,
    /// Next expiration.
    pub next: Option<Expiry>,
    /// Expirations since the last read.
    pub expirations: u64,
}

impl TimerFdState {
    /// Lazily credit elapsed expirations. After firing, a one-shot timer's
    /// `next` becomes `None`; a periodic timer's `next` advances by whole
    /// intervals (the kernel never lets it lag more than one interval; our
    /// loop matches by construction since we advance fully).
    pub fn fire_due(&mut self) {
        let Some(interval) = self.interval else {
            if self.next.is_some_and(|e| e.due().is_some()) {
                self.expirations += 1;
                self.next = None;
            }
            return;
        };
        let Some(next) = self.next else { return };
        let Some(late) = next.due() else { return };
        // Every skipped period counts toward read(2), not only the first.
        let period = interval.as_nanos().max(1);
        let steps = 1 + late.as_nanos() / period;
        self.expirations = self.expirations.saturating_add(steps.min(u64::MAX as u128) as u64);
        let nanos = steps * period;
        let advance = Duration::new((nanos / 1_000_000_000) as u64, (nanos % 1_000_000_000) as u32);
        self.next = match next {
            Expiry::Mono(time) => time.checked_add(advance).map(Expiry::Mono),
            Expiry::Real(time) => time.checked_add(advance).map(Expiry::Real),
        };
    }
}

/// One registration inside an epoll instance.
#[derive(Debug, Clone, Copy)]
pub struct EpollInterest {
    /// The event mask as registered (`EPOLLIN` etc., plus mode bits).
    pub events: u32,
    /// Opaque user data echoed on delivery.
    pub data: u64,
    /// Last reported readiness — the edge-trigger memory (`EPOLLET`).
    pub last_ready: u32,
    /// `EPOLLONESHOT` re-arm state: false until MOD re-enables.
    pub armed: bool,
}

/// An `epoll_create1` instance: the interest table, keyed by sandbox fd.
#[derive(Debug, Default)]
pub struct EpollState {
    /// Registered fds and their interests.
    pub interests: BTreeMap<i32, EpollInterest>,
}

/// A `signalfd4` descriptor: the mask of signals it reads from the process
/// pending set.
#[derive(Debug)]
pub struct SignalFdState {
    /// Mask of signals this fd delivers (as passed to `signalfd4`).
    pub mask: SigSet,
}

/// A synthetic file served by the Sentry (`/proc`, `/sys` stubs). Content
/// is generated at open time from the requesting task's state.
#[derive(Debug)]
pub struct MemFileState {
    /// The whole file content.
    pub content: Vec<u8>,
    /// Read cursor (shared by dup/fork copies via the `Arc`).
    pub offset: u64,
    /// Whether writes are accepted (memfd) or refused (`/proc` stubs).
    pub writable: bool,
}

/// What one sandbox fd refers to.
#[derive(Debug, Clone)]
pub enum FdEntry {
    /// Inherited stdio (0/1/2): serviced by the supervisor's identically
    /// numbered fd, as in Stage 1.
    Stdio {
        /// The supervisor-side fd (identical number).
        host_fd: i32,
    },
    /// A regular file living in the Gofer.
    File {
        /// The shared Gofer fid and file cursor.
        file: Arc<crate::p9client::OpenFile>,
        /// Root-relative path (used by the Stage 11 page cache for
        /// write-back; the fid may be closed while the cache lives).
        path: String,
    },
    /// A directory living in the Gofer.
    Dir {
        /// The shared Gofer fid and directory resume cookie.
        file: Arc<crate::p9client::OpenFile>,
        /// Root-relative path.
        path: String,
    },
    /// A socket living in the netstack (Stage 3).
    Socket(SocketEntry),
    /// One of the child's few *real* fds from before the jump. It must
    /// really close in the child, so `close` on it answers CONTINUE.
    RealFd {
        /// The fd number in the child.
        fd: i32,
    },
    /// The read end of a pipe (Stage 4).
    PipeRead {
        /// Shared read endpoint.
        inner: Arc<PipeEnd>,
    },
    /// The write end of a pipe (Stage 4).
    PipeWrite {
        /// Shared write endpoint.
        inner: Arc<PipeEnd>,
    },
    /// An eventfd (Stage 4).
    EventFd(Arc<Mutex<EventFdState>>),
    /// A timerfd (Stage 4).
    TimerFd(Arc<Mutex<TimerFdState>>),
    /// A signalfd (Stage 4).
    SignalFd(Arc<Mutex<SignalFdState>>),
    /// An epoll instance (Stage 4).
    EpollFd(Arc<Mutex<EpollState>>),
    /// A Sentry-synthesized file (Stage 4 /proc and /sys stubs).
    MemFile(Arc<Mutex<MemFileState>>),
    /// The virtual `/dev/null` (reads EOF, writes vanish) and `/dev/zero`
    /// (reads zeros) — Stage 5, so shells and daemons can background and
    /// discard without a host device node.
    NullDev {
        /// false = /dev/null, true = /dev/zero.
        zero: bool,
    },
    /// The session's controlling terminal, opened through the host
    /// `/dev/tty` by the supervisor (Stage 5 tty support). Unlike stdio the
    /// virtual fd number differs from the host fd, so ioctls cannot
    /// CONTINUE — the supervisor performs them on `host_fd` and copies the
    /// results (see `crate::ioctl`). This is the terminal half of the stdio
    /// identity exception to the Sentry/Gofer separation: terminals are
    /// serviced by the Sentry, files by the Gofer.
    Tty {
        /// The supervisor-side fd for the host `/dev/tty`.
        host_fd: i32,
    },
    /// A synthetic directory (Stage 8): /proc, /proc/<pid>, /sys,
    /// /sys/kernel, or /dev. `getdents64` enumerates the generated entries;
    /// `read` is EISDIR; stat reports a directory.
    SynthDir {
        /// Which synthetic filesystem.
        kind: SynthKind,
        /// Mount-relative path ("" = the mount root).
        rel: String,
        /// `getdents64` resume cookie (index of the next entry); shared by
        /// dup/fork copies via the `Arc`.
        offset: Arc<Mutex<u64>>,
    },
    /// A regular file in a tmpfs instance (Stage 8). The node `Arc` is the
    /// inode (content shared by every opener); `desc` is the per-open-
    /// description offset (dup/fork share it, matching Linux).
    TmpfsFile {
        /// Owning instance id (for the umount EBUSY check).
        fs_id: u64,
        /// The inode.
        node: Arc<crate::tmpfs::TmpfsNode>,
        /// Per-open-description file offset.
        desc: Arc<Mutex<u64>>,
    },
    /// A directory in a tmpfs instance (Stage 8).
    TmpfsDir {
        /// Owning instance id (for the umount EBUSY check).
        fs_id: u64,
        /// The directory inode.
        node: Arc<crate::tmpfs::TmpfsNode>,
        /// `getdents64` resume cookie, shared per open description.
        desc: Arc<Mutex<u64>>,
    },
}

/// The synthetic filesystems behind the VFS's Proc/Sys/Dev mounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SynthKind {
    /// procfs.
    Proc,
    /// sysfs.
    Sys,
    /// The device filesystem.
    Dev,
}

/// One slot of the fd table: the entry plus the descriptor-level flags
/// Linux keeps in `struct fdtable`/`struct file` (`FD_CLOEXEC`, the
/// `O_APPEND`/`O_NONBLOCK` status flags).
#[derive(Debug, Clone)]
pub struct FdSlot {
    /// What the fd refers to.
    pub entry: FdEntry,
    /// Close-on-exec: dropped from the table by `execve` (Stage 4).
    pub cloexec: bool,
    /// `O_APPEND` | `O_NONBLOCK` status flags (per open description in
    /// Linux; per slot here — dup and fork copies share the slot flags,
    /// `F_SETFL` on either is visible in both).
    pub status: u32,
}

/// The sandbox's fd table plus its working directory.
#[derive(Debug)]
pub struct FdTable {
    /// Sparse fd → slot map; fds are allocated lowest-free, like Linux.
    table: BTreeMap<i32, FdSlot>,
    /// Virtual current working directory, root-relative ("" = root).
    cwd: String,
}

impl FdTable {
    /// A fresh table with stdio entries and the given real fds registered.
    pub fn new(real_fds: &[i32]) -> Self {
        let mut table = BTreeMap::new();
        for fd in 0..=2 {
            table.insert(
                fd,
                FdSlot {
                    entry: FdEntry::Stdio { host_fd: fd },
                    cloexec: false,
                    status: 0,
                },
            );
        }
        for &fd in real_fds {
            table.insert(
                fd,
                FdSlot {
                    entry: FdEntry::RealFd { fd },
                    cloexec: false,
                    status: 0,
                },
            );
        }
        Self {
            table,
            cwd: String::new(),
        }
    }

    /// Allocate the lowest free fd for `entry` (Linux semantics).
    pub fn install(&mut self, entry: FdEntry) -> i32 {
        self.install_slot(
            FdSlot {
                entry,
                cloexec: false,
                status: 0,
            },
        )
    }

    /// Install with descriptor flags: `cloexec` from `O_CLOEXEC` etc., and
    /// `status` flags (`O_NONBLOCK`, `O_APPEND`) for the open description.
    pub fn install_flags(&mut self, entry: FdEntry, cloexec: bool, status: u32) -> i32 {
        self.install_slot(FdSlot {
            entry,
            cloexec,
            status,
        })
    }

    /// Allocate the lowest free fd for a fully specified slot.
    pub fn install_slot(&mut self, slot: FdSlot) -> i32 {
        let mut fd = 0;
        while self.table.contains_key(&fd) {
            fd += 1;
        }
        self.table.insert(fd, slot);
        fd
    }

    /// Install a fully specified slot at exactly `fd`, replacing any
    /// occupant without side effects (the caller closes the victim).
    pub fn install_slot_at(&mut self, fd: i32, slot: FdSlot) {
        self.table.insert(fd, slot);
    }

    /// Look up an entry.
    pub fn get(&self, fd: i32) -> Option<&FdEntry> {
        self.table.get(&fd).map(|s| &s.entry)
    }

    /// Look up an entry mutably.
    pub fn get_mut(&mut self, fd: i32) -> Option<&mut FdEntry> {
        self.table.get_mut(&fd).map(|s| &mut s.entry)
    }

    /// Look up the full slot (descriptor flags).
    pub fn slot(&self, fd: i32) -> Option<&FdSlot> {
        self.table.get(&fd)
    }

    /// Look up the full slot mutably (fcntl status flags).
    pub fn slot_mut(&mut self, fd: i32) -> Option<&mut FdSlot> {
        self.table.get_mut(&fd)
    }

    /// Whether the fd exists (EBADF checks).
    pub fn contains(&self, fd: i32) -> bool {
        self.table.contains_key(&fd)
    }

    /// Install `entry` at exactly `new_fd`, closing any occupant (dup2).
    pub fn install_at(&mut self, new_fd: i32, entry: FdEntry, cloexec: bool) {
        self.table.insert(
            new_fd,
            FdSlot {
                entry,
                cloexec,
                status: 0,
            },
        );
    }

    /// Remove and return the slot (close(2)).
    pub fn remove_slot(&mut self, fd: i32) -> Option<FdSlot> {
        self.table.remove(&fd)
    }

    /// The next fd >= `min` that is free (F_DUPFD semantics).
    pub fn first_free_at(&self, min: i32) -> Option<i32> {
        (min..).find(|fd| !self.table.contains_key(fd))
    }

    /// The virtual cwd ("" = root).
    pub fn cwd(&self) -> &str {
        &self.cwd
    }

    /// Set the virtual cwd (root-relative form; "" = root).
    pub fn set_cwd(&mut self, cwd: String) {
        self.cwd = cwd;
    }

    /// Remove `fd` from every epoll set in the table (Linux semantics:
    /// closing a fd automatically deregisters it from all epoll
    /// instances; without this the dead fd would report POLLNVAL forever).
    pub fn remove_from_epoll_sets(&mut self, fd: i32) {
        for slot in self.table.values_mut() {
            if let FdEntry::EpollFd(state) = &slot.entry {
                state.lock().unwrap().interests.remove(&fd);
            }
        }
    }

    /// Iterate over every entry in the table (e.g. to find remaining
    /// references to a shared host fd before closing it).
    pub fn table_values(&self) -> impl Iterator<Item = &FdEntry> {
        self.table.values().map(|slot| &slot.entry)
    }

    /// Every fd with `cloexec` set, for exec's table sweep.
    pub fn cloexec_fds(&self) -> Vec<i32> {        self.table
            .iter()
            .filter(|(_, s)| s.cloexec)
            .map(|(&fd, _)| fd)
            .collect()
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
            match self.table.get(&dirfd).map(|s| &s.entry) {
                Some(FdEntry::Dir { path, .. }) => path,
                Some(_) => return Err(errno::ENOTDIR),
                None => return Err(errno::EBADF),
            }
        };
        Ok(normalize(&format!("{base}/{path}")))
    }

    /// Fork: copy every slot. Entries with `Arc` state (pipes, pollables,
    /// mem files and Gofer files) share it — the open-file-description rule.
    pub fn clone_for_fork(&self) -> Self {
        Self {
            table: self.table.clone(),
            cwd: self.cwd.clone(),
        }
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
    use microvisor_abi::poll::O_APPEND;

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
        let mut fs = FdTable::new(&[]);
        assert_eq!(fs.resolve_at(microvisor_abi::AT_FDCWD, "/etc/x").unwrap(), "etc/x");
        assert_eq!(fs.resolve_at(microvisor_abi::AT_FDCWD, "rel").unwrap(), "rel");
        let fd = fs.install(FdEntry::Dir {
            file: crate::p9client::OpenFile::detached(9),
            path: "var/log".into(),
        });
        assert_eq!(fs.resolve_at(fd, "syslog").unwrap(), "var/log/syslog");
        assert_eq!(fs.resolve_at(fd, "/abs").unwrap(), "abs");
        assert_eq!(fs.resolve_at(999, "x").unwrap_err(), errno::EBADF);
    }

    #[test]
    fn install_allocates_lowest_free() {
        let mut fs = FdTable::new(&[]);
        let a = fs.install(FdEntry::Stdio { host_fd: 7 });
        assert_eq!(a, 3);
        fs.remove_slot(1);
        let b = fs.install(FdEntry::Stdio { host_fd: 8 });
        assert_eq!(b, 1); // the freed slot is reused first
    }

    #[test]
    fn slots_carry_flags() {
        let mut fs = FdTable::new(&[]);
        let fd = fs.install_flags(
            FdEntry::MemFile(Arc::new(Mutex::new(MemFileState {
                content: b"hi".to_vec(),
                offset: 0,
                writable: false,
            }))),
            true,
            O_APPEND,
        );
        let slot = fs.slot(fd).unwrap();
        assert!(slot.cloexec);
        assert_eq!(slot.status & O_APPEND, O_APPEND);
        assert_eq!(fs.cloexec_fds(), vec![fd]);
    }

    #[test]
    fn pipe_ends_share_state_and_fork_copies_share_it_too() {
        let (inner, writer) = PipeEnd::pair();
        let mut fs = FdTable::new(&[]);
        let r = fs.install(FdEntry::PipeRead {
            inner: Arc::clone(&inner),
        });
        let _w = fs.install(FdEntry::PipeWrite {
            inner: writer,
        });
        // Fork copies the table; the Arc field is cloned => same queue.
        let copy = fs.clone_for_fork();
        match copy.get(r) {
            Some(FdEntry::PipeRead { inner: i2 }) => assert!(Arc::ptr_eq(i2, &inner)),
            _ => panic!("expected the pipe read end"),
        }
    }

    #[test]
    fn timerfd_lazy_expiry() {
        let mut t = TimerFdState {
            clockid: 1,
            interval: Some(Duration::from_millis(5)),
            next: Some(Expiry::Mono(Instant::now() - Duration::from_millis(100))),
            expirations: 0,
        };
        t.fire_due();
        assert!(t.expirations >= 2, "credits elapsed periods: {}", t.expirations);
        t.expirations = 0;
        t.next = None;
        t.fire_due();
        assert_eq!(t.expirations, 0);
    }
}
