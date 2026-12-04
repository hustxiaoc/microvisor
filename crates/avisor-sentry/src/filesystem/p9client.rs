//! The Sentry's 9P client: how syscall handlers talk to the Gofer.
//!
//! One transaction at a time over the Unix socket, guarded by the
//! `tokio::sync::Mutex` the `Kernel` wraps this in — the Gofer is
//! single-threaded, so pipelining would buy nothing at this stage (gVisor's
//! gofer connection is likewise a simple request/response channel; tag
//! multiplexing becomes interesting only when the Gofer goes concurrent).
//!
//! ## Stage 21: async transport, two lifetimes
//!
//! The client has two wire modes ([`Wire`]):
//!
//! - **Blocking** — plain `libc::read`/`write` on the raw socket. This mode
//!   exists because the supervisor's spawn sequence (workdir creation, mask
//!   classification, `/etc/passwd` lookup, ELF loading) talks to the Gofer
//!   *before the tokio runtime may exist*: every `fork` happens in
//!   `spawn`/`spawn_gofer`, and a runtime must never be created before those
//!   forks (its worker threads would not survive into the children). The
//!   synchronous entry points are [`P9Client::connect`] and the
//!   `*_blocking` helpers; they are used only by `crate::supervisor`'s
//!   pre-fork setup.
//! - **Async** — a [`tokio::net::UnixStream`] registered with the Sentry's
//!   runtime. `Sandbox::run_inner` performs the one-time switch with
//!   [`P9Client::enable_async`] before any task can dispatch; every syscall
//!   handler then uses the `async fn` wrappers, whose `.await`s yield the
//!   executor instead of pinning a worker thread on socket I/O.
//!
//! The mutex-serialized transaction model is unchanged: exactly one request
//! is in flight at a time and the response tag must match the request tag.
//!
//! Every wrapper returns `io::Result` with the *host errno the Gofer
//! reported*, so handlers can pass real Linux errors back to the sandbox.

use std::io;
use std::os::fd::FromRawFd;
use std::os::unix::io::RawFd;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

use avisor_abi::p9::{self, MSIZE, RMessage, TMessage, VERSION, decode_r, encode_t};

/// The transport behind a [`P9Client`]; see the module docs for why both
/// modes exist.
enum Wire {
    /// Pre-runtime blocking I/O on the owned socket fd (`libc::read`/`write`,
    /// retried on `EINTR`). Only `connect` and the `*_blocking` setup helpers
    /// use this arm; an async wrapper finding this arm means `enable_async`
    /// was never called — a loud error, never a silent executor block.
    Blocking(RawFd),
    /// Post-`enable_async` I/O through the Sentry runtime's reactor.
    Async(UnixStream),
}

/// A connected 9P client. Owns the socket fd in both wire modes.
pub struct P9Client {
    wire: Wire,
    /// Next tag to use; wraps at u16::MAX (fine: one outstanding request).
    next_tag: u16,
    /// Next fid to allocate (0 is the root, attached at connect).
    next_fid: u32,
    /// Set false by [`close`](Self::close) so Drop doesn't double-close.
    open: bool,
}

/// The field set of a fid- or path-based setattr request.
///
/// The `mask` selects which values are meaningful. Timestamp nanoseconds may
/// contain Linux's `UTIME_NOW` or `UTIME_OMIT` sentinels. Grouping the fields
/// keeps the 9P client methods readable and prevents positional timestamp
/// arguments from being accidentally exchanged.
#[derive(Debug, Clone, Copy, Default)]
pub struct Setattr {
    /// `AT_SYMLINK_NOFOLLOW` semantics for the final component.
    pub nofollow: bool,
    /// `SETATTR_*` selector bits.
    pub mask: u32,
    /// New mode (when `SETATTR_MODE` is set).
    pub mode: u32,
    /// New uid (when `SETATTR_UID` is set).
    pub uid: u32,
    /// New gid (when `SETATTR_GID` is set).
    pub gid: u32,
    /// New size (when `SETATTR_SIZE` is set).
    pub size: u64,
    /// New access-time seconds (when `SETATTR_ATIME` is set).
    pub atime_sec: i64,
    /// New access-time nanoseconds.
    pub atime_nsec: i64,
    /// New modification-time seconds (when `SETATTR_MTIME` is set).
    pub mtime_sec: i64,
    /// New modification-time nanoseconds.
    pub mtime_nsec: i64,
}

/// One open file description for a Gofer-backed openat(2). Fork and dup
/// share both its positioned-I/O cursor and the lifetime of its 9P fid.
#[derive(Debug)]
pub struct OpenFile {
    pub(crate) fid: u32,
    /// The shared positioned-I/O cursor. A leaf lock: never held across an
    /// `.await` (the gofer mutex is the outer serializer for cursor
    /// read/advance sequences — see `Kernel::sys_read`).
    pub(crate) offset: Mutex<u64>,
    /// Fid-clunk queue toward the Kernel's drainer task (Stage 21).
    ///
    /// `Drop` cannot lock the async gofer mutex, and it can fire on any
    /// thread (a dispatch task, the reactor task, the main reaper thread),
    /// so the fid is handed off through this unbounded channel instead;
    /// `Sandbox::run_inner`'s drainer task performs the actual `Tclunk`.
    clunk_tx: tokio::sync::mpsc::UnboundedSender<u32>,
}

impl OpenFile {
    /// Bind a successfully opened fid to the clunk queue that will release it.
    pub(crate) fn new(fid: u32, clunk_tx: &tokio::sync::mpsc::UnboundedSender<u32>) -> Arc<Self> {
        Arc::new(Self {
            fid,
            offset: Mutex::new(0),
            clunk_tx: clunk_tx.clone(),
        })
    }

    /// A description with no drainer behind it (unit tests only): the channel
    /// is real but its receiver is dropped, so `Drop`'s send is a no-op.
    #[cfg(test)]
    pub(crate) fn detached(fid: u32) -> Arc<Self> {
        let (clunk_tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        Arc::new(Self {
            fid,
            offset: Mutex::new(0),
            clunk_tx,
        })
    }
}

impl Drop for OpenFile {
    fn drop(&mut self) {
        // Non-blocking hand-off, safe from any thread and from outside the
        // runtime. If the receiver is already gone (shutdown drained it), the
        // Gofer connection is closing too and the fid dies with it — the same
        // outcome the old `client.open` liveness check produced.
        let _ = self.clunk_tx.send(self.fid);
    }
}

impl P9Client {
    /// Perform the version handshake and attach fid 0 to the sandbox root.
    ///
    /// Synchronous on purpose: the supervisor connects (and does its whole
    /// container-setup conversation) before the tokio runtime may exist —
    /// see the module docs. `enable_async` switches the transport later.
    pub fn connect(sock: RawFd) -> io::Result<Self> {
        let mut client = Self {
            wire: Wire::Blocking(sock),
            next_tag: 1,
            next_fid: 1,
            open: true,
        };
        let r = client.transact_blocking(&TMessage::Version {
            msize: MSIZE,
            version: VERSION.into(),
        })?;
        match r {
            RMessage::Version { version, .. } if version == VERSION => {}
            other => return Err(io::Error::other(format!("bad 9P version reply: {other:?}"))),
        }
        let r = client.transact_blocking(&TMessage::Attach { fid: 0 })?;
        match r {
            RMessage::Attach { .. } => Ok(client),
            other => Err(io::Error::other(format!("bad 9P attach reply: {other:?}"))),
        }
    }

    /// Switch the transport to the Sentry's tokio runtime.
    ///
    /// Called exactly once by `Sandbox::run_inner` before any task can
    /// dispatch. Sets `O_NONBLOCK` (tokio's contract for registered fds) and
    /// registers the socket with the runtime's reactor, so it must run with a
    /// runtime context active — inside `Runtime::block_on` or a spawned task.
    /// Idempotent: a second call is a no-op.
    pub fn enable_async(&mut self) -> io::Result<()> {
        let Wire::Blocking(sock) = self.wire else {
            return Ok(());
        };
        // SAFETY: fcntl on our own live socket; F_GETFL/F_SETFL only toggle
        // the descriptor's status flags.
        let flags = unsafe { libc::fcntl(sock, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: as above; adds O_NONBLOCK and keeps every other flag.
        if unsafe { libc::fcntl(sock, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `sock` is owned by this client and moved into the stream —
        // the Wire::Blocking arm is replaced below, so exactly one owner
        // (the UnixStream) remains.
        let std_stream = unsafe { std::os::unix::net::UnixStream::from_raw_fd(sock) };
        self.wire = Wire::Async(UnixStream::from_std(std_stream)?);
        Ok(())
    }

    /// Whether the connection is still usable (not closed at shutdown). The
    /// clunk drainer consults this before issuing `Tclunk`, mirroring the old
    /// `OpenFile::drop` liveness check.
    pub fn is_open(&self) -> bool {
        self.open
    }

    /// One request/response round trip on the blocking wire. `Rlerror`
    /// becomes `Err(errno)`.
    fn transact_blocking(&mut self, msg: &TMessage) -> io::Result<RMessage> {
        let Wire::Blocking(sock) = self.wire else {
            return Err(io::Error::other("blocking 9P transaction on an async wire"));
        };
        let tag = self.next_tag;
        self.next_tag = self.next_tag.wrapping_add(1);
        write_all(sock, &encode_t(tag, msg))?;
        let (rtype, rtag, body) = read_frame(sock)?;
        if rtag != tag {
            return Err(io::Error::other(format!(
                "9P tag mismatch: sent {tag}, got {rtag}"
            )));
        }
        match decode_r(rtype, &body).map_err(|e| io::Error::other(e.to_string()))? {
            RMessage::LError { errno } => Err(io::Error::from_raw_os_error(errno as i32)),
            ok => Ok(ok),
        }
    }

    /// One request/response round trip on the async wire. `Rlerror` becomes
    /// `Err(errno)`. The tag check is unchanged from the blocking design:
    /// transactions are mutex-serialized, so a mismatch means the stream is
    /// desynchronized and the connection is unusable.
    async fn transact(&mut self, msg: &TMessage) -> io::Result<RMessage> {
        let tag = self.next_tag;
        self.next_tag = self.next_tag.wrapping_add(1);
        let Wire::Async(stream) = &mut self.wire else {
            // The pre-runtime setup uses the *_blocking twins; reaching this
            // arm means enable_async was skipped — fail loudly rather than
            // block an executor worker on a synchronous read.
            return Err(io::Error::other(
                "async 9P transaction before P9Client::enable_async",
            ));
        };
        stream.write_all(&encode_t(tag, msg)).await?;
        let (rtype, rtag, body) = read_frame_async(stream).await?;
        if rtag != tag {
            return Err(io::Error::other(format!(
                "9P tag mismatch: sent {tag}, got {rtag}"
            )));
        }
        match decode_r(rtype, &body).map_err(|e| io::Error::other(e.to_string()))? {
            RMessage::LError { errno } => Err(io::Error::from_raw_os_error(errno as i32)),
            ok => Ok(ok),
        }
    }

    /// Allocate a fresh fid number.
    fn alloc_fid(&mut self) -> u32 {
        let fid = self.next_fid;
        self.next_fid = self.next_fid.wrapping_add(1).max(1);
        fid
    }

    // -----------------------------------------------------------------
    // Pre-runtime (blocking) setup helpers — used only by the supervisor's
    // spawn sequence, before `enable_async`. They are the synchronous twins
    // of the async wrappers below and share their wire encoding.
    // -----------------------------------------------------------------

    /// `Tgetattr` by path, blocking wire (spawn-time mount classification).
    pub(crate) fn getattr_path_blocking(
        &mut self,
        path: &str,
        nofollow: bool,
    ) -> io::Result<Vec<u8>> {
        match self.transact_blocking(&TMessage::Getattr {
            fid: u32::MAX,
            path: root_wart(path),
            nofollow,
        })? {
            RMessage::Getattr { stat } => Ok(stat),
            other => Err(io::Error::other(format!("bad getattr reply: {other:?}"))),
        }
    }

    /// `Tmkdir`, blocking wire (spawn-time workdir creation).
    pub(crate) fn mkdir_blocking(&mut self, path: &str, mode: u32) -> io::Result<()> {
        match self.transact_blocking(&TMessage::Mkdir {
            path: path.into(),
            mode,
        })? {
            RMessage::Mkdir => Ok(()),
            other => Err(io::Error::other(format!("bad mkdir reply: {other:?}"))),
        }
    }

    /// `Tread`-loop whole-file read, blocking wire (spawn-time ELF and
    /// /etc/passwd loading).
    pub(crate) fn read_whole_file_blocking(&mut self, path: &str, max: u64) -> io::Result<Vec<u8>> {
        let (fid, _qid) = {
            let fid = self.alloc_fid();
            match self.transact_blocking(&TMessage::Lopen {
                fid,
                path: path.into(),
                flags: libc::O_RDONLY as u32,
                mode: 0,
            })? {
                RMessage::Lopen { qid, .. } => (fid, qid),
                other => return Err(io::Error::other(format!("bad lopen reply: {other:?}"))),
            }
        };
        let mut out = Vec::new();
        let mut offset = 0u64;
        loop {
            let chunk = match self.transact_blocking(&TMessage::Read {
                fid,
                offset,
                count: 1024 * 1024,
            })? {
                RMessage::Read { data } => data,
                other => return Err(io::Error::other(format!("bad read reply: {other:?}"))),
            };
            if chunk.is_empty() {
                break;
            }
            offset += chunk.len() as u64;
            out.extend_from_slice(&chunk);
            if out.len() as u64 > max {
                let _ = self.transact_blocking(&TMessage::Clunk { fid });
                return Err(io::Error::other(format!("file {path:?} too large")));
            }
        }
        let _ = self.transact_blocking(&TMessage::Clunk { fid });
        Ok(out)
    }

    // -----------------------------------------------------------------
    // Async wrappers — the syscall-dispatch API (Stage 21).
    // -----------------------------------------------------------------

    /// `Tlopen`: open a root-relative path; returns the bound fid and the
    /// file's qid (whose type tells files from directories).
    pub async fn lopen(&mut self, path: &str, flags: u32, mode: u32) -> io::Result<(u32, p9::Qid)> {
        let fid = self.alloc_fid();
        match self
            .transact(&TMessage::Lopen {
                fid,
                path: path.into(),
                flags,
                mode,
            })
            .await?
        {
            RMessage::Lopen { qid, .. } => Ok((fid, qid)),
            other => Err(io::Error::other(format!("bad lopen reply: {other:?}"))),
        }
    }

    /// `Tread`: positioned read.
    pub async fn read(&mut self, fid: u32, offset: u64, count: u32) -> io::Result<Vec<u8>> {
        match self
            .transact(&TMessage::Read { fid, offset, count })
            .await?
        {
            RMessage::Read { data } => Ok(data),
            other => Err(io::Error::other(format!("bad read reply: {other:?}"))),
        }
    }

    /// `Twrite`: positioned write; returns bytes written.
    pub async fn write(&mut self, fid: u32, offset: u64, data: &[u8]) -> io::Result<u32> {
        match self
            .transact(&TMessage::Write {
                fid,
                offset,
                data: data.to_vec(),
            })
            .await?
        {
            RMessage::Write { count } => Ok(count),
            other => Err(io::Error::other(format!("bad write reply: {other:?}"))),
        }
    }

    /// `Tclunk`: close a fid. Errors are swallowed by callers on close(2)'s
    /// behalf (close is not allowed to fail meaningfully here).
    pub async fn clunk(&mut self, fid: u32) -> io::Result<()> {
        match self.transact(&TMessage::Clunk { fid }).await? {
            RMessage::Clunk => Ok(()),
            other => Err(io::Error::other(format!("bad clunk reply: {other:?}"))),
        }
    }

    /// `Tgetattr` by fid.
    pub async fn getattr_fid(&mut self, fid: u32) -> io::Result<Vec<u8>> {
        match self
            .transact(&TMessage::Getattr {
                fid,
                path: String::new(),
                nofollow: false,
            })
            .await?
        {
            RMessage::Getattr { stat } => Ok(stat),
            other => Err(io::Error::other(format!("bad getattr reply: {other:?}"))),
        }
    }

    /// `Tgetattr` by path.
    pub async fn getattr_path(&mut self, path: &str, nofollow: bool) -> io::Result<Vec<u8>> {
        match self
            .transact(&TMessage::Getattr {
                fid: u32::MAX,
                path: root_wart(path),
                nofollow,
            })
            .await?
        {
            RMessage::Getattr { stat } => Ok(stat),
            other => Err(io::Error::other(format!("bad getattr reply: {other:?}"))),
        }
    }

    /// `Tstatfs` by fid, returning the native Linux x86_64 `struct statfs`.
    ///
    /// The Gofer calls `fstatfs(2)` on the host descriptor bound to `fid`.
    /// A missing fid is returned as the Gofer's `EBADF`.
    pub async fn statfs_fid(&mut self, fid: u32) -> io::Result<Vec<u8>> {
        match self
            .transact(&TMessage::Statfs {
                fid,
                path: String::new(),
            })
            .await?
        {
            RMessage::Statfs { statfs } => Ok(statfs),
            other => Err(io::Error::other(format!("bad statfs reply: {other:?}"))),
        }
    }

    /// `Tstatfs` by confined root-relative path.
    ///
    /// The Gofer resolves `path` with `openat2(RESOLVE_IN_ROOT)` and performs
    /// `fstatfs(2)` on the resulting `O_PATH` handle. The returned bytes are
    /// the native Linux x86_64 `struct statfs`.
    pub async fn statfs_path(&mut self, path: &str) -> io::Result<Vec<u8>> {
        match self
            .transact(&TMessage::Statfs {
                fid: u32::MAX,
                path: root_wart(path),
            })
            .await?
        {
            RMessage::Statfs { statfs } => Ok(statfs),
            other => Err(io::Error::other(format!("bad statfs reply: {other:?}"))),
        }
    }

    /// `Treaddir`: raw host `getdents64` records from cookie `offset`.
    pub async fn readdir(&mut self, fid: u32, offset: u64, count: u32) -> io::Result<Vec<u8>> {
        match self
            .transact(&TMessage::Readdir { fid, offset, count })
            .await?
        {
            RMessage::Readdir { data } => Ok(data),
            other => Err(io::Error::other(format!("bad readdir reply: {other:?}"))),
        }
    }

    /// `Treadlink`.
    pub async fn readlink(&mut self, path: &str) -> io::Result<String> {
        match self
            .transact(&TMessage::Readlink { path: path.into() })
            .await?
        {
            RMessage::Readlink { target } => Ok(target),
            other => Err(io::Error::other(format!("bad readlink reply: {other:?}"))),
        }
    }

    /// `Taccess`.
    pub async fn access(&mut self, path: &str, mode: u32) -> io::Result<()> {
        match self
            .transact(&TMessage::Access {
                path: path.into(),
                mode,
            })
            .await?
        {
            RMessage::Access => Ok(()),
            other => Err(io::Error::other(format!("bad access reply: {other:?}"))),
        }
    }

    /// `Tmkdir`.
    pub async fn mkdir(&mut self, path: &str, mode: u32) -> io::Result<()> {
        match self
            .transact(&TMessage::Mkdir {
                path: path.into(),
                mode,
            })
            .await?
        {
            RMessage::Mkdir => Ok(()),
            other => Err(io::Error::other(format!("bad mkdir reply: {other:?}"))),
        }
    }

    /// `Tunlinkat`.
    pub async fn unlinkat(&mut self, path: &str, flags: u32) -> io::Result<()> {
        match self
            .transact(&TMessage::Unlinkat {
                path: path.into(),
                flags,
            })
            .await?
        {
            RMessage::Unlinkat => Ok(()),
            other => Err(io::Error::other(format!("bad unlinkat reply: {other:?}"))),
        }
    }

    /// `Tsymlink`: create `path` pointing at `target`.
    pub async fn symlink(&mut self, target: &str, path: &str) -> io::Result<()> {
        match self
            .transact(&TMessage::Symlink {
                target: target.into(),
                path: path.into(),
            })
            .await?
        {
            RMessage::Symlink => Ok(()),
            other => Err(io::Error::other(format!("bad symlink reply: {other:?}"))),
        }
    }

    /// `Tsetattr`: mutate the fields selected by `mask` on an open fid.
    pub async fn setattr(&mut self, fid: u32, attrs: &Setattr) -> io::Result<()> {
        match self
            .transact(&TMessage::Setattr {
                fid,
                mask: attrs.mask,
                mode: attrs.mode,
                uid: attrs.uid,
                gid: attrs.gid,
                size: attrs.size,
                atime_sec: attrs.atime_sec,
                atime_nsec: attrs.atime_nsec,
                mtime_sec: attrs.mtime_sec,
                mtime_nsec: attrs.mtime_nsec,
            })
            .await?
        {
            RMessage::Setattr => Ok(()),
            other => Err(io::Error::other(format!("bad setattr reply: {other:?}"))),
        }
    }

    /// `TsetattrPath`: path-based chmod/chown/truncate, confined in the Gofer.
    pub async fn setattr_path(&mut self, path: &str, a: &Setattr) -> io::Result<()> {
        match self
            .transact(&TMessage::SetattrPath {
                path: path.into(),
                nofollow: u8::from(a.nofollow),
                mask: a.mask,
                mode: a.mode,
                uid: a.uid,
                gid: a.gid,
                size: a.size,
                atime_sec: a.atime_sec,
                atime_nsec: a.atime_nsec,
                mtime_sec: a.mtime_sec,
                mtime_nsec: a.mtime_nsec,
            })
            .await?
        {
            RMessage::SetattrPath => Ok(()),
            other => Err(io::Error::other(format!(
                "bad setattr-path reply: {other:?}"
            ))),
        }
    }

    /// `Tfsync` on an open fid (`datasync` selects fdatasync).
    pub async fn fsync(&mut self, fid: u32, datasync: bool) -> io::Result<()> {
        match self
            .transact(&TMessage::Fsync {
                fid,
                datasync: u8::from(datasync),
            })
            .await?
        {
            RMessage::Fsync => Ok(()),
            other => Err(io::Error::other(format!("bad fsync reply: {other:?}"))),
        }
    }

    /// `Trename`: `renameat2(2)` between two root-relative paths.
    pub async fn rename(&mut self, old: &str, new: &str, flags: u32) -> io::Result<()> {
        match self
            .transact(&TMessage::Rename {
                old: old.into(),
                new: new.into(),
                flags,
            })
            .await?
        {
            RMessage::Rename => Ok(()),
            other => Err(io::Error::other(format!("bad rename reply: {other:?}"))),
        }
    }

    /// `Tlink`: hard link `old` to `new`, both root-relative.
    pub async fn link(&mut self, old: &str, new: &str) -> io::Result<()> {
        match self
            .transact(&TMessage::Link {
                old: old.into(),
                new: new.into(),
            })
            .await?
        {
            RMessage::Link => Ok(()),
            other => Err(io::Error::other(format!("bad link reply: {other:?}"))),
        }
    }

    /// Read a whole root-relative file through the Gofer (positioned reads
    /// in 1 MiB chunks, clunk on the way out). `max` bounds the allocation —
    /// a hostile or mistaken path must not make the Sentry read unbounded
    /// memory. Used by exec (the new image).
    pub async fn read_whole_file(&mut self, path: &str, max: u64) -> io::Result<Vec<u8>> {
        let (fid, _qid) = self.lopen(path, libc::O_RDONLY as u32, 0).await?;
        let mut out = Vec::new();
        let mut offset = 0u64;
        loop {
            let chunk = self.read(fid, offset, 1024 * 1024).await?;
            if chunk.is_empty() {
                break;
            }
            offset += chunk.len() as u64;
            out.extend_from_slice(&chunk);
            if out.len() as u64 > max {
                let _ = self.clunk(fid).await;
                return Err(io::Error::other(format!("file {path:?} too large")));
            }
        }
        let _ = self.clunk(fid).await;
        Ok(out)
    }

    /// Close the connection explicitly (used at sandbox shutdown so the Gofer
    /// sees EOF and exits). Async because the shutdown sequence is the one
    /// place that orders it against in-flight dispatches; `Drop` remains as
    /// the plain fd-close fallback.
    pub async fn close(&mut self) {
        if !self.open {
            return;
        }
        self.open = false;
        match &mut self.wire {
            Wire::Async(stream) => {
                // SHUT_WR delivers EOF to the Gofer's read side, which is its
                // exit signal; the fd itself closes when the stream drops.
                let _ = stream.shutdown().await;
            }
            Wire::Blocking(sock) => {
                // SAFETY: we own the fd and close it exactly once (`open` is
                // already false, so Drop will not repeat this).
                unsafe {
                    let _ = libc::close(*sock);
                }
            }
        }
    }
}

impl Drop for P9Client {
    fn drop(&mut self) {
        if self.open {
            // An Async wire closes its fd by dropping the UnixStream; only
            // the blocking wire needs an explicit close here.
            if let Wire::Blocking(sock) = self.wire {
                // SAFETY: we own the fd and close it exactly once.
                unsafe {
                    let _ = libc::close(sock);
                }
            }
            self.open = false;
        }
    }
}

/// Wire wart: an empty path means "stat by fid" in this dialect, so the root
/// (root-relative "") travels as "." — the Gofer's open_confined maps "." to
/// the root itself.
fn root_wart(path: &str) -> String {
    if path.is_empty() {
        ".".into()
    } else {
        path.into()
    }
}

/// Read one response frame on the blocking wire: returns (type, tag, body).
fn read_frame(sock: RawFd) -> io::Result<(u8, u16, Vec<u8>)> {
    let mut size_buf = [0u8; 4];
    read_exact(sock, &mut size_buf)?;
    let size = u32::from_le_bytes(size_buf) as usize;
    // Rclunk (among others) has no body; the header already includes size.
    if !(p9::HEADER_LEN..=MSIZE as usize).contains(&size) {
        return Err(io::Error::other(format!("bad 9P frame size {size}")));
    }
    let mut frame = vec![0u8; size];
    frame[..4].copy_from_slice(&size_buf);
    read_exact(sock, &mut frame[4..])?;
    let (t, tag, body) = p9::unframe(&frame).map_err(|e| io::Error::other(e.to_string()))?;
    Ok((t, tag, body.to_vec()))
}

/// Read one response frame on the async wire: returns (type, tag, body).
async fn read_frame_async(stream: &mut UnixStream) -> io::Result<(u8, u16, Vec<u8>)> {
    let mut size_buf = [0u8; 4];
    read_exact_async(stream, &mut size_buf).await?;
    let size = u32::from_le_bytes(size_buf) as usize;
    // Rclunk (among others) has no body; the header already includes size.
    if !(p9::HEADER_LEN..=MSIZE as usize).contains(&size) {
        return Err(io::Error::other(format!("bad 9P frame size {size}")));
    }
    let mut frame = vec![0u8; size];
    frame[..4].copy_from_slice(&size_buf);
    read_exact_async(stream, &mut frame[4..]).await?;
    let (t, tag, body) = p9::unframe(&frame).map_err(|e| io::Error::other(e.to_string()))?;
    Ok((t, tag, body.to_vec()))
}

/// Read exactly `buf.len()` bytes on the blocking wire, retrying on EINTR.
fn read_exact(sock: RawFd, buf: &mut [u8]) -> io::Result<()> {
    let mut got = 0;
    while got < buf.len() {
        // SAFETY: buf[got..] is valid writable memory.
        let n = unsafe { libc::read(sock, buf[got..].as_mut_ptr().cast(), buf.len() - got) };
        if n == 0 {
            return Err(io::Error::other("Gofer closed the 9P connection"));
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

/// Read exactly `buf.len()` bytes on the async wire. tokio's `read_exact`
/// surfaces a clean peer close as `UnexpectedEof`; translate it to the same
/// message the blocking reader produced.
async fn read_exact_async(stream: &mut UnixStream, buf: &mut [u8]) -> io::Result<()> {
    match stream.read_exact(buf).await {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
            Err(io::Error::other("Gofer closed the 9P connection"))
        }
        Err(e) => Err(e),
    }
}

/// Write all of `buf` on the blocking wire, retrying on EINTR.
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
