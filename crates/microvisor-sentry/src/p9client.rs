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

/// One open file description for a Gofer-backed openat(2). Fork and dup
/// share both its positioned-I/O cursor and the lifetime of its 9P fid.
#[derive(Debug)]
pub struct OpenFile {
    pub(crate) fid: u32,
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
