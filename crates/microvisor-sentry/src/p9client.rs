//! The Sentry's 9P client: how syscall handlers talk to the Gofer.
//!
//! One blocking transaction at a time over the Unix socket, guarded by the
//! `Mutex` the `Kernel` wraps this in — the Gofer is single-threaded, so
//! pipelining would buy nothing at this stage (gVisor's gofer connection is
//! likewise a simple request/response channel; tag multiplexing becomes
//! interesting only when the Gofer goes concurrent).
//!
//! Every wrapper returns `io::Result` with the *host errno the Gofer
//! reported*, so handlers can pass real Linux errors back to the sandbox.

use std::io;
use std::os::unix::io::RawFd;
use std::sync::{Arc, Mutex, Weak};

use microvisor_abi::p9::{
    self, MSIZE, RMessage, TMessage, VERSION, decode_r, encode_t,
};

/// A connected 9P client. Owns the socket fd.
pub struct P9Client {
    sock: RawFd,
    /// Next tag to use; wraps at u16::MAX (fine: one outstanding request).
    next_tag: u16,
    /// Next fid to allocate (0 is the root, attached at connect).
    next_fid: u32,
    /// Set false by [`close`](Self::close) so Drop doesn't double-close.
    open: bool,
}

/// The field set of a path-based setattr request (see
/// [`microvisor_abi::p9::TMessage::SetattrPath`]): which attributes to
/// change and their values. Grouped so the client method stays readable.
#[derive(Debug, Clone, Copy, Default)]
pub struct PathSetattr {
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
}

/// One open file description for a Gofer-backed openat(2). Fork and dup
/// share both its positioned-I/O cursor and the lifetime of its 9P fid.
#[derive(Debug)]
pub struct OpenFile {    pub(crate) fid: u32,
    pub(crate) offset: Mutex<u64>,
    client: Weak<Mutex<P9Client>>,
}

impl OpenFile {
    /// Bind a successfully opened fid to the client that will clunk it.
    pub(crate) fn new(fid: u32, client: &Arc<Mutex<P9Client>>) -> Arc<Self> {
        Arc::new(Self { fid, offset: Mutex::new(0), client: Arc::downgrade(client) })
    }

    #[cfg(test)]
    pub(crate) fn detached(fid: u32) -> Arc<Self> {
        Arc::new(Self { fid, offset: Mutex::new(0), client: Weak::new() })
    }
}

impl Drop for OpenFile {
    fn drop(&mut self) {
        if let Some(client) = self.client.upgrade() {
            let mut client = client.lock().unwrap();
            if client.open {
                // Linux close cannot keep its fd alive after an I/O error.
                let _ = client.clunk(self.fid);
            }
        }
    }
}

impl P9Client {
    /// Perform the version handshake and attach fid 0 to the sandbox root.
    pub fn connect(sock: RawFd) -> io::Result<Self> {
        let mut client = Self {
            sock,
            next_tag: 1,
            next_fid: 1,
            open: true,
        };
        let r = client.transact(&TMessage::Version {
            msize: MSIZE,
            version: VERSION.into(),
        })?;
        match r {
            RMessage::Version { version, .. } if version == VERSION => {}
            other => return Err(io::Error::other(format!("bad 9P version reply: {other:?}"))),
        }
        let r = client.transact(&TMessage::Attach { fid: 0 })?;
        match r {
            RMessage::Attach { .. } => Ok(client),
            other => Err(io::Error::other(format!("bad 9P attach reply: {other:?}"))),
        }
    }

    /// One request/response round trip. `Rlerror` becomes `Err(errno)`.
    fn transact(&mut self, msg: &TMessage) -> io::Result<RMessage> {
        let tag = self.next_tag;
        self.next_tag = self.next_tag.wrapping_add(1);
        write_all(self.sock, &encode_t(tag, msg))?;
        let (rtype, rtag, body) = read_frame(self.sock)?;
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

    /// `Tlopen`: open a root-relative path; returns the bound fid and the
    /// file's qid (whose type tells files from directories).
    pub fn lopen(&mut self, path: &str, flags: u32, mode: u32) -> io::Result<(u32, p9::Qid)> {
        let fid = self.alloc_fid();
        match self.transact(&TMessage::Lopen {
            fid,
            path: path.into(),
            flags,
            mode,
        })? {
            RMessage::Lopen { qid, .. } => Ok((fid, qid)),
            other => Err(io::Error::other(format!("bad lopen reply: {other:?}"))),
        }
    }

    /// `Tread`: positioned read.
    pub fn read(&mut self, fid: u32, offset: u64, count: u32) -> io::Result<Vec<u8>> {
        match self.transact(&TMessage::Read { fid, offset, count })? {
            RMessage::Read { data } => Ok(data),
            other => Err(io::Error::other(format!("bad read reply: {other:?}"))),
        }
    }

    /// `Twrite`: positioned write; returns bytes written.
    pub fn write(&mut self, fid: u32, offset: u64, data: &[u8]) -> io::Result<u32> {
        match self.transact(&TMessage::Write {
            fid,
            offset,
            data: data.to_vec(),
        })? {
            RMessage::Write { count } => Ok(count),
            other => Err(io::Error::other(format!("bad write reply: {other:?}"))),
        }
    }

    /// `Tclunk`: close a fid. Errors are swallowed by callers on close(2)'s
    /// behalf (close is not allowed to fail meaningfully here).
    pub fn clunk(&mut self, fid: u32) -> io::Result<()> {
        match self.transact(&TMessage::Clunk { fid })? {
            RMessage::Clunk => Ok(()),
            other => Err(io::Error::other(format!("bad clunk reply: {other:?}"))),
        }
    }

    /// `Tgetattr` by fid.
    pub fn getattr_fid(&mut self, fid: u32) -> io::Result<Vec<u8>> {
        match self.transact(&TMessage::Getattr {
            fid,
            path: String::new(),
            nofollow: false,
        })? {
            RMessage::Getattr { stat } => Ok(stat),
            other => Err(io::Error::other(format!("bad getattr reply: {other:?}"))),
        }
    }

    /// `Tgetattr` by path.
    pub fn getattr_path(&mut self, path: &str, nofollow: bool) -> io::Result<Vec<u8>> {
        // Wire wart: an empty path means "stat by fid" in this dialect, so
        // the root (root-relative "") travels as "." — the Gofer's
        // open_confined maps "." to the root itself.
        let path = if path.is_empty() { "." } else { path };
        match self.transact(&TMessage::Getattr {
            fid: u32::MAX,
            path: path.into(),
            nofollow,
        })? {
            RMessage::Getattr { stat } => Ok(stat),
            other => Err(io::Error::other(format!("bad getattr reply: {other:?}"))),
        }
    }

    /// `Treaddir`: raw host `getdents64` records from cookie `offset`.
    pub fn readdir(&mut self, fid: u32, offset: u64, count: u32) -> io::Result<Vec<u8>> {
        match self.transact(&TMessage::Readdir { fid, offset, count })? {
            RMessage::Readdir { data } => Ok(data),
            other => Err(io::Error::other(format!("bad readdir reply: {other:?}"))),
        }
    }

    /// `Treadlink`.
    pub fn readlink(&mut self, path: &str) -> io::Result<String> {
        match self.transact(&TMessage::Readlink { path: path.into() })? {
            RMessage::Readlink { target } => Ok(target),
            other => Err(io::Error::other(format!("bad readlink reply: {other:?}"))),
        }
    }

    /// `Taccess`.
    pub fn access(&mut self, path: &str, mode: u32) -> io::Result<()> {
        match self.transact(&TMessage::Access {
            path: path.into(),
            mode,
        })? {
            RMessage::Access => Ok(()),
            other => Err(io::Error::other(format!("bad access reply: {other:?}"))),
        }
    }

    /// `Tmkdir`.
    pub fn mkdir(&mut self, path: &str, mode: u32) -> io::Result<()> {
        match self.transact(&TMessage::Mkdir {
            path: path.into(),
            mode,
        })? {
            RMessage::Mkdir => Ok(()),
            other => Err(io::Error::other(format!("bad mkdir reply: {other:?}"))),
        }
    }

    /// `Tunlinkat`.
    pub fn unlinkat(&mut self, path: &str, flags: u32) -> io::Result<()> {
        match self.transact(&TMessage::Unlinkat {
            path: path.into(),
            flags,
        })? {
            RMessage::Unlinkat => Ok(()),
            other => Err(io::Error::other(format!("bad unlinkat reply: {other:?}"))),
        }
    }

    /// `Tsymlink`: create `path` pointing at `target`.
    pub fn symlink(&mut self, target: &str, path: &str) -> io::Result<()> {
        match self.transact(&TMessage::Symlink {
            target: target.into(),
            path: path.into(),
        })? {
            RMessage::Symlink => Ok(()),
            other => Err(io::Error::other(format!("bad symlink reply: {other:?}"))),
        }
    }

    /// `Tsetattr`: mutate the fields selected by `mask` on an open fid.
    pub fn setattr(
        &mut self,
        fid: u32,
        mask: u32,
        mode: u32,
        uid: u32,
        gid: u32,
        size: u64,
    ) -> io::Result<()> {
        match self.transact(&TMessage::Setattr { fid, mask, mode, uid, gid, size })? {
            RMessage::Setattr => Ok(()),
            other => Err(io::Error::other(format!("bad setattr reply: {other:?}"))),
        }
    }

    /// `TsetattrPath`: path-based chmod/chown/truncate, confined in the Gofer.
    pub fn setattr_path(&mut self, path: &str, a: &PathSetattr) -> io::Result<()> {
        match self.transact(&TMessage::SetattrPath {
            path: path.into(),
            nofollow: u8::from(a.nofollow),
            mask: a.mask,
            mode: a.mode,
            uid: a.uid,
            gid: a.gid,
            size: a.size,
        })? {
            RMessage::SetattrPath => Ok(()),
            other => Err(io::Error::other(format!("bad setattr-path reply: {other:?}"))),
        }
    }

    /// `Tfsync` on an open fid (`datasync` selects fdatasync).
    pub fn fsync(&mut self, fid: u32, datasync: bool) -> io::Result<()> {
        match self.transact(&TMessage::Fsync { fid, datasync: u8::from(datasync) })? {
            RMessage::Fsync => Ok(()),
            other => Err(io::Error::other(format!("bad fsync reply: {other:?}"))),
        }
    }

    /// `Trename`: `renameat2(2)` between two root-relative paths.
    pub fn rename(&mut self, old: &str, new: &str, flags: u32) -> io::Result<()> {
        match self.transact(&TMessage::Rename {
            old: old.into(),
            new: new.into(),
            flags,
        })? {
            RMessage::Rename => Ok(()),
            other => Err(io::Error::other(format!("bad rename reply: {other:?}"))),
        }
    }

    /// `Tlink`: hard link `old` to `new`, both root-relative.
    pub fn link(&mut self, old: &str, new: &str) -> io::Result<()> {
        match self.transact(&TMessage::Link { old: old.into(), new: new.into() })? {
            RMessage::Link => Ok(()),
            other => Err(io::Error::other(format!("bad link reply: {other:?}"))),
        }
    }

    /// Read a whole root-relative file through the Gofer (positioned reads
    /// in 1 MiB chunks, clunk on the way out). `max` bounds the allocation —
    /// a hostile or mistaken path must not make the Sentry read unbounded
    /// memory. Used by exec (the new image) and by the supervisor's
    /// container-style program loading (the initial binary and its
    /// interpreter resolve inside the root, never on the host).
    pub fn read_whole_file(&mut self, path: &str, max: u64) -> io::Result<Vec<u8>> {
        let (fid, _qid) = self.lopen(path, libc::O_RDONLY as u32, 0)?;
        let mut out = Vec::new();
        let mut offset = 0u64;
        loop {
            let chunk = self.read(fid, offset, 1024 * 1024)?;
            if chunk.is_empty() {
                break;
            }
            offset += chunk.len() as u64;
            out.extend_from_slice(&chunk);
            if out.len() as u64 > max {
                let _ = self.clunk(fid);
                return Err(io::Error::other(format!("file {path:?} too large")));
            }
        }
        let _ = self.clunk(fid);
        Ok(out)
    }

    /// Close the socket explicitly (used at sandbox shutdown so the Gofer
    /// sees EOF and exits; Drop would do it, but shutdown wants ordering).
    pub fn close(&mut self) {
        if self.open {
            // SAFETY: we own the fd and close it exactly once.
            unsafe {
                let _ = libc::close(self.sock);
            }
            self.open = false;
        }
    }
}

impl Drop for P9Client {
    fn drop(&mut self) {
        self.close();
    }
}

/// Read one response frame: returns (type, tag, body).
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

/// Read exactly `buf.len()` bytes, retrying on EINTR.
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

/// Write all of `buf`, retrying on EINTR.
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
