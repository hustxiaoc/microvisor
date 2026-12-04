//! A 9P2000.L subset: message framing and codec.
//!
//! 9P is the Plan 9 file-system protocol gVisor uses between its Sentry and
//! Gofer: the Sentry translates sandbox file syscalls into 9P messages, and
//! the Gofer — the only component allowed to touch the host file system —
//! executes them. Every message is `[u32 size][u8 type][u16 tag][payload]`
//! (size includes the 7 header bytes), and every `T*` request is answered by
//! the matching `R*` response with the same tag, or by `Rlerror` carrying a
//! positive errno. Strings are `[u16 len][bytes]`.
//!
//! ## Documented deviations from stock 9P2000.L
//!
//! - **No `Twalk`.** Stock 9P resolves paths one component at a time
//!   (`Twalk`); we fold resolution into the operations themselves: the Sentry
//!   resolves the *virtual* path (cwd, `.`, `..`) and sends one root-relative
//!   path string, and the Gofer confines it with `openat2(RESOLVE_IN_ROOT)`
//!   (see `avisor-gofer`). Message numbers are the real 9P2000.L ones
//!   where a corresponding message exists.
//! - **`Tgetattr` carries an optional path.** Empty path = stat by fid;
//!   otherwise stat by root-relative path (with a no-follow flag). Stock 9P
//!   would `Twalk` to the file first.
//! - **`Rreaddir` carries raw host `getdents64` bytes** instead of 9P
//!   `p9_dirent` records — the child wants `linux_dirent64` anyway, so the
//!   Gofer proxies the host records and the Sentry adjusts offsets.
//! - **`Rgetattr` carries the raw 144-byte x86_64 `struct stat`** for the
//!   same reason: one ABI end to end.
//!
//! The codec is pure safe code with bounds checks, unit-tested below.

/// `Rlerror`: the universal failure response (`linux/9p.h: P9_RLERROR`).
pub const R_LERROR: u8 = 7;
/// `Tstatfs`/`Rstatfs` use their 9P2000.L message numbers. This teaching
/// protocol additionally permits a confined path when no fid is available.
pub const T_STATFS: u8 = 8;
pub const R_STATFS: u8 = 9;
pub const T_GETATTR: u8 = 24;
pub const R_GETATTR: u8 = 25;
pub const T_READLINK: u8 = 22;
pub const R_READLINK: u8 = 23;
pub const T_READDIR: u8 = 40;
pub const R_READDIR: u8 = 41;
pub const T_ACCESS: u8 = 66;
pub const R_ACCESS: u8 = 67;
pub const T_MKDIR: u8 = 72;
pub const R_MKDIR: u8 = 73;
pub const T_UNLINKAT: u8 = 76;
pub const R_UNLINKAT: u8 = 77;
/// `Tsymlink`/`Tsetattr`/`Trenameat`/`Tfsync` — the Stage 5 mutating
/// extensions, using the 9P2000.L numbers for the same operations.
pub const T_SYMLINK: u8 = 16;
pub const R_SYMLINK: u8 = 17;
pub const T_SETATTR: u8 = 26;
pub const R_SETATTR: u8 = 27;
/// Path-based variant of `Tsetattr` (no 9P2000.L counterpart).
pub const T_SETATTR_PATH: u8 = 78;
pub const R_SETATTR_PATH: u8 = 79;
pub const T_FSYNC: u8 = 50;
pub const R_FSYNC: u8 = 51;
pub const T_RENAME: u8 = 74;
pub const R_RENAME: u8 = 75;
/// `Tlink` (9P2000.L number): hard link within the root.
pub const T_LINK: u8 = 70;
pub const R_LINK: u8 = 71;
pub const T_VERSION: u8 = 100;
pub const R_VERSION: u8 = 101;
pub const T_ATTACH: u8 = 104;
pub const R_ATTACH: u8 = 105;
pub const T_LOPEN: u8 = 112;
pub const R_LOPEN: u8 = 113;
pub const T_READ: u8 = 116;
pub const R_READ: u8 = 117;
pub const T_WRITE: u8 = 118;
pub const R_WRITE: u8 = 119;
pub const T_CLUNK: u8 = 120;
pub const R_CLUNK: u8 = 121;

/// The protocol version string negotiated in Tversion/Rversion.
pub const VERSION: &str = "9P2000.L";

/// Maximum message size we negotiate (`msize`). 64 KiB keeps directory reads
/// and file reads chunky without demanding big buffers.
pub const MSIZE: u32 = 65536;

/// A `qid` identifies a file in 9P (type/version/path). We fill it with
/// honest values where cheap (type from the mode, path = inode) — the Sentry
/// treats it as opaque.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Qid {
    /// `QTDIR` (0x80) for directories, 0 otherwise.
    pub qtype: u8,
    /// Version (we always report 0).
    pub version: u32,
    /// Path (we report the inode number).
    pub path: u64,
}

/// Requests (Sentry → Gofer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TMessage {
    /// Protocol handshake; must be the first message.
    Version { msize: u32, version: String },
    /// Attach `fid` to the sandbox root.
    Attach { fid: u32 },
    /// Open (or create) a root-relative path; binds the result to `fid`.
    Lopen {
        fid: u32,
        path: String,
        flags: u32,
        mode: u32,
    },
    /// Positioned read.
    Read { fid: u32, offset: u64, count: u32 },
    /// Positioned write.
    Write {
        fid: u32,
        offset: u64,
        data: Vec<u8>,
    },
    /// Drop a fid (close).
    Clunk { fid: u32 },
    /// Stat: by fid when `path` is empty, else by root-relative path.
    Getattr {
        fid: u32,
        path: String,
        nofollow: bool,
    },
    /// Filesystem statistics: by fid when `path` is empty, otherwise by a
    /// confined root-relative path.
    Statfs { fid: u32, path: String },
    /// Directory read: host `getdents64` records starting at cookie `offset`.
    Readdir { fid: u32, offset: u64, count: u32 },
    /// Read a symlink's target by root-relative path.
    Readlink { path: String },
    /// `faccessat(2)` by root-relative path.
    Access { path: String, mode: u32 },
    /// `mkdirat(2)` by root-relative path.
    Mkdir { path: String, mode: u32 },
    /// `unlinkat(2)` by root-relative path (`flags`: `AT_REMOVEDIR`).
    Unlinkat { path: String, flags: u32 },
    /// `symlinkat(2)`: create `path` pointing at `target` (both root-relative;
    /// `target` is stored verbatim, possibly relative).
    Symlink { target: String, path: String },
    /// `fchmod`/`fchown`/`ftruncate`/`futimens` on an open fid, selected by
    /// `mask` (`SETATTR_*` bits below). Timestamp fields preserve Linux
    /// `UTIME_NOW` and `UTIME_OMIT` values verbatim. For O_PATH-pinned fids
    /// the Gofer uses empty-path syscall variants where Linux supports them.
    Setattr {
        fid: u32,
        mask: u32,
        mode: u32,
        uid: u32,
        gid: u32,
        size: u64,
        atime_sec: i64,
        atime_nsec: i64,
        mtime_sec: i64,
        mtime_nsec: i64,
    },
    /// Path-based `fchmodat`/`fchownat`/`truncate` confined to the root:
    /// the Gofer opens the parent and applies the change (`nofollow` selects
    /// `AT_SYMLINK_NOFOLLOW`; `size` opens the object writable instead).
    SetattrPath {
        path: String,
        nofollow: u8,
        mask: u32,
        mode: u32,
        uid: u32,
        gid: u32,
        size: u64,
        atime_sec: i64,
        atime_nsec: i64,
        mtime_sec: i64,
        mtime_nsec: i64,
    },
    /// `fsync`/`fdatasync` on an open fid (`datasync` selects the syscall).
    Fsync { fid: u32, datasync: u8 },
    /// `renameat2(2)` between two root-relative paths (`flags`: RENAME_*).
    Rename {
        old: String,
        new: String,
        flags: u32,
    },
    /// `linkat(2)`: hard link `old` (existing) to `new`, both root-relative.
    Link { old: String, new: String },
}

/// `Tsetattr.mask` bits (9P2000.L `P9_SETATTR_*`).
pub const SETATTR_MODE: u32 = 0x1;
pub const SETATTR_UID: u32 = 0x2;
pub const SETATTR_GID: u32 = 0x4;
pub const SETATTR_SIZE: u32 = 0x8;
/// Set access time from the explicit timestamp fields.
pub const SETATTR_ATIME: u32 = 0x10;
/// Set modification time from the explicit timestamp fields.
pub const SETATTR_MTIME: u32 = 0x20;

/// Responses (Gofer → Sentry). Failures are [`RMessage::LError`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RMessage {
    Version {
        msize: u32,
        version: String,
    },
    Attach {
        qid: Qid,
    },
    Lopen {
        qid: Qid,
        iounit: u32,
    },
    Read {
        data: Vec<u8>,
    },
    Write {
        count: u32,
    },
    Clunk,
    /// The raw 144-byte x86_64 `struct stat`.
    Getattr {
        stat: Vec<u8>,
    },
    /// The raw x86_64 `struct statfs`.
    Statfs {
        statfs: Vec<u8>,
    },
    /// Raw host `getdents64` records (possibly empty at end of directory).
    Readdir {
        data: Vec<u8>,
    },
    Readlink {
        target: String,
    },
    Access,
    Mkdir,
    Unlinkat,
    Symlink,
    Setattr,
    SetattrPath,
    Fsync,
    Rename,
    Link,
    /// Failure with a positive errno.
    LError {
        errno: u32,
    },
}

/// Codec errors: malformed frames are protocol violations and kill the
/// connection (the Gofer exits; the Sentry fails the syscall with EIO).
#[derive(Debug, PartialEq, Eq)]
pub enum P9Error {
    /// Frame shorter than declared, or payload truncated.
    Truncated,
    /// Unknown message type byte.
    UnknownType(u8),
    /// A field failed to decode (bad UTF-8, bad length).
    Malformed,
}

impl core::fmt::Display for P9Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Truncated => write!(f, "truncated 9P frame"),
            Self::UnknownType(t) => write!(f, "unknown 9P message type {t}"),
            Self::Malformed => write!(f, "malformed 9P payload"),
        }
    }
}

impl std::error::Error for P9Error {}

// ---------------------------------------------------------------------------
// Little-endian writer / reader primitives
// ---------------------------------------------------------------------------

/// Byte writer for one message body.
pub struct Encoder {
    buf: Vec<u8>,
}

impl Encoder {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }
    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    pub fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    /// 9P string: u16 length prefix + bytes.
    pub fn string(&mut self, s: &str) {
        self.u16(s.len() as u16);
        self.buf.extend_from_slice(s.as_bytes());
    }
    pub fn bytes(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }
    pub fn qid(&mut self, q: &Qid) {
        self.u8(q.qtype);
        self.u32(q.version);
        self.u64(q.path);
    }
    /// Finish the body.
    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

impl Default for Encoder {
    fn default() -> Self {
        Self::new()
    }
}

/// Bounds-checked reader over a message body.
pub struct Decoder<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], P9Error> {
        let end = self.pos.checked_add(n).ok_or(P9Error::Truncated)?;
        if end > self.buf.len() {
            return Err(P9Error::Truncated);
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    pub fn u8(&mut self) -> Result<u8, P9Error> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16, P9Error> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    pub fn u32(&mut self) -> Result<u32, P9Error> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    pub fn u64(&mut self) -> Result<u64, P9Error> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    pub fn string(&mut self) -> Result<String, P9Error> {
        let len = self.u16()? as usize;
        let bytes = self.take(len)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| P9Error::Malformed)
    }
    /// The remaining bytes (for variable-length payloads like read data).
    pub fn rest(&mut self) -> Vec<u8> {
        let s = self.buf[self.pos..].to_vec();
        self.pos = self.buf.len();
        s
    }
    pub fn qid(&mut self) -> Result<Qid, P9Error> {
        Ok(Qid {
            qtype: self.u8()?,
            version: self.u32()?,
            path: self.u64()?,
        })
    }
}

// ---------------------------------------------------------------------------
// Frame encode/decode
// ---------------------------------------------------------------------------

/// Frame header size: u32 size + u8 type + u16 tag.
pub const HEADER_LEN: usize = 7;

fn frame(msg_type: u8, tag: u16, body: Vec<u8>) -> Vec<u8> {
    let size = (HEADER_LEN + body.len()) as u32;
    let mut out = Vec::with_capacity(size as usize);
    out.extend_from_slice(&size.to_le_bytes());
    out.push(msg_type);
    out.extend_from_slice(&tag.to_le_bytes());
    out.extend_from_slice(&body);
    out
}

/// Split a frame into (type, tag, body). The caller has already read exactly
/// `size` bytes from the socket.
pub fn unframe(frame_bytes: &[u8]) -> Result<(u8, u16, &[u8]), P9Error> {
    if frame_bytes.len() < HEADER_LEN {
        return Err(P9Error::Truncated);
    }
    let msg_type = frame_bytes[4];
    let tag = u16::from_le_bytes([frame_bytes[5], frame_bytes[6]]);
    Ok((msg_type, tag, &frame_bytes[HEADER_LEN..]))
}

/// Encode a request.
pub fn encode_t(tag: u16, msg: &TMessage) -> Vec<u8> {
    let mut e = Encoder::new();
    let t = match msg {
        TMessage::Version { msize, version } => {
            e.u32(*msize);
            e.string(version);
            T_VERSION
        }
        TMessage::Attach { fid } => {
            e.u32(*fid);
            T_ATTACH
        }
        TMessage::Lopen {
            fid,
            path,
            flags,
            mode,
        } => {
            e.u32(*fid);
            e.string(path);
            e.u32(*flags);
            e.u32(*mode);
            T_LOPEN
        }
        TMessage::Read { fid, offset, count } => {
            e.u32(*fid);
            e.u64(*offset);
            e.u32(*count);
            T_READ
        }
        TMessage::Write { fid, offset, data } => {
            e.u32(*fid);
            e.u64(*offset);
            e.u32(data.len() as u32);
            e.bytes(data);
            T_WRITE
        }
        TMessage::Clunk { fid } => {
            e.u32(*fid);
            T_CLUNK
        }
        TMessage::Getattr {
            fid,
            path,
            nofollow,
        } => {
            e.u32(*fid);
            e.u8(u8::from(*nofollow));
            e.string(path);
            T_GETATTR
        }
        TMessage::Statfs { fid, path } => {
            e.u32(*fid);
            e.string(path);
            T_STATFS
        }
        TMessage::Readdir { fid, offset, count } => {
            e.u32(*fid);
            e.u64(*offset);
            e.u32(*count);
            T_READDIR
        }
        TMessage::Readlink { path } => {
            e.string(path);
            T_READLINK
        }
        TMessage::Access { path, mode } => {
            e.string(path);
            e.u32(*mode);
            T_ACCESS
        }
        TMessage::Mkdir { path, mode } => {
            e.string(path);
            e.u32(*mode);
            T_MKDIR
        }
        TMessage::Unlinkat { path, flags } => {
            e.string(path);
            e.u32(*flags);
            T_UNLINKAT
        }
        TMessage::Symlink { target, path } => {
            e.string(target);
            e.string(path);
            T_SYMLINK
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
            e.u32(*fid);
            e.u32(*mask);
            e.u32(*mode);
            e.u32(*uid);
            e.u32(*gid);
            e.u64(*size);
            e.u64(*atime_sec as u64);
            e.u64(*atime_nsec as u64);
            e.u64(*mtime_sec as u64);
            e.u64(*mtime_nsec as u64);
            T_SETATTR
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
            e.string(path);
            e.u8(*nofollow);
            e.u32(*mask);
            e.u32(*mode);
            e.u32(*uid);
            e.u32(*gid);
            e.u64(*size);
            e.u64(*atime_sec as u64);
            e.u64(*atime_nsec as u64);
            e.u64(*mtime_sec as u64);
            e.u64(*mtime_nsec as u64);
            T_SETATTR_PATH
        }
        TMessage::Fsync { fid, datasync } => {
            e.u32(*fid);
            e.u8(*datasync);
            T_FSYNC
        }
        TMessage::Rename { old, new, flags } => {
            e.string(old);
            e.string(new);
            e.u32(*flags);
            T_RENAME
        }
        TMessage::Link { old, new } => {
            e.string(old);
            e.string(new);
            T_LINK
        }
    };
    frame(t, tag, e.into_vec())
}

/// Decode a request (Gofer side).
pub fn decode_t(msg_type: u8, body: &[u8]) -> Result<TMessage, P9Error> {
    let mut d = Decoder::new(body);
    Ok(match msg_type {
        T_VERSION => TMessage::Version {
            msize: d.u32()?,
            version: d.string()?,
        },
        T_ATTACH => TMessage::Attach { fid: d.u32()? },
        T_LOPEN => TMessage::Lopen {
            fid: d.u32()?,
            path: d.string()?,
            flags: d.u32()?,
            mode: d.u32()?,
        },
        T_READ => TMessage::Read {
            fid: d.u32()?,
            offset: d.u64()?,
            count: d.u32()?,
        },
        T_WRITE => {
            let fid = d.u32()?;
            let offset = d.u64()?;
            let len = d.u32()? as usize;
            let mut data = d.rest();
            if data.len() != len {
                return Err(P9Error::Truncated);
            }
            data.truncate(len);
            TMessage::Write { fid, offset, data }
        }
        T_CLUNK => TMessage::Clunk { fid: d.u32()? },
        T_GETATTR => TMessage::Getattr {
            fid: d.u32()?,
            nofollow: d.u8()? != 0,
            path: d.string()?,
        },
        T_STATFS => TMessage::Statfs {
            fid: d.u32()?,
            path: d.string()?,
        },
        T_READDIR => TMessage::Readdir {
            fid: d.u32()?,
            offset: d.u64()?,
            count: d.u32()?,
        },
        T_READLINK => TMessage::Readlink { path: d.string()? },
        T_ACCESS => TMessage::Access {
            path: d.string()?,
            mode: d.u32()?,
        },
        T_MKDIR => TMessage::Mkdir {
            path: d.string()?,
            mode: d.u32()?,
        },
        T_UNLINKAT => TMessage::Unlinkat {
            path: d.string()?,
            flags: d.u32()?,
        },
        T_SYMLINK => TMessage::Symlink {
            target: d.string()?,
            path: d.string()?,
        },
        T_SETATTR => TMessage::Setattr {
            fid: d.u32()?,
            mask: d.u32()?,
            mode: d.u32()?,
            uid: d.u32()?,
            gid: d.u32()?,
            size: d.u64()?,
            atime_sec: d.u64()? as i64,
            atime_nsec: d.u64()? as i64,
            mtime_sec: d.u64()? as i64,
            mtime_nsec: d.u64()? as i64,
        },
        T_SETATTR_PATH => TMessage::SetattrPath {
            path: d.string()?,
            nofollow: d.u8()?,
            mask: d.u32()?,
            mode: d.u32()?,
            uid: d.u32()?,
            gid: d.u32()?,
            size: d.u64()?,
            atime_sec: d.u64()? as i64,
            atime_nsec: d.u64()? as i64,
            mtime_sec: d.u64()? as i64,
            mtime_nsec: d.u64()? as i64,
        },
        T_FSYNC => TMessage::Fsync {
            fid: d.u32()?,
            datasync: d.u8()?,
        },
        T_RENAME => TMessage::Rename {
            old: d.string()?,
            new: d.string()?,
            flags: d.u32()?,
        },
        T_LINK => TMessage::Link {
            old: d.string()?,
            new: d.string()?,
        },
        other => return Err(P9Error::UnknownType(other)),
    })
}

/// Encode a response.
pub fn encode_r(tag: u16, msg: &RMessage) -> Vec<u8> {
    let mut e = Encoder::new();
    let t = match msg {
        RMessage::Version { msize, version } => {
            e.u32(*msize);
            e.string(version);
            R_VERSION
        }
        RMessage::Attach { qid } => {
            e.qid(qid);
            R_ATTACH
        }
        RMessage::Lopen { qid, iounit } => {
            e.qid(qid);
            e.u32(*iounit);
            R_LOPEN
        }
        RMessage::Read { data } => {
            e.u32(data.len() as u32);
            e.bytes(data);
            R_READ
        }
        RMessage::Write { count } => {
            e.u32(*count);
            R_WRITE
        }
        RMessage::Clunk => R_CLUNK,
        RMessage::Getattr { stat } => {
            e.bytes(stat);
            R_GETATTR
        }
        RMessage::Statfs { statfs } => {
            e.bytes(statfs);
            R_STATFS
        }
        RMessage::Readdir { data } => {
            e.u32(data.len() as u32);
            e.bytes(data);
            R_READDIR
        }
        RMessage::Readlink { target } => {
            e.string(target);
            R_READLINK
        }
        RMessage::Access => R_ACCESS,
        RMessage::Mkdir => R_MKDIR,
        RMessage::Unlinkat => R_UNLINKAT,
        RMessage::Symlink => R_SYMLINK,
        RMessage::Setattr => R_SETATTR,
        RMessage::SetattrPath => R_SETATTR_PATH,
        RMessage::Fsync => R_FSYNC,
        RMessage::Rename => R_RENAME,
        RMessage::Link => R_LINK,
        RMessage::LError { errno } => {
            e.u32(*errno);
            R_LERROR
        }
    };
    frame(t, tag, e.into_vec())
}

/// Decode a response (Sentry side).
pub fn decode_r(msg_type: u8, body: &[u8]) -> Result<RMessage, P9Error> {
    let mut d = Decoder::new(body);
    Ok(match msg_type {
        R_VERSION => RMessage::Version {
            msize: d.u32()?,
            version: d.string()?,
        },
        R_ATTACH => RMessage::Attach { qid: d.qid()? },
        R_LOPEN => RMessage::Lopen {
            qid: d.qid()?,
            iounit: d.u32()?,
        },
        R_READ => {
            let len = d.u32()? as usize;
            let mut data = d.rest();
            if data.len() != len {
                return Err(P9Error::Truncated);
            }
            data.truncate(len);
            RMessage::Read { data }
        }
        R_WRITE => RMessage::Write { count: d.u32()? },
        R_CLUNK => RMessage::Clunk,
        R_GETATTR => RMessage::Getattr { stat: d.rest() },
        R_STATFS => RMessage::Statfs { statfs: d.rest() },
        R_READDIR => {
            let len = d.u32()? as usize;
            let mut data = d.rest();
            if data.len() != len {
                return Err(P9Error::Truncated);
            }
            data.truncate(len);
            RMessage::Readdir { data }
        }
        R_READLINK => RMessage::Readlink {
            target: d.string()?,
        },
        R_ACCESS => RMessage::Access,
        R_MKDIR => RMessage::Mkdir,
        R_UNLINKAT => RMessage::Unlinkat,
        R_SYMLINK => RMessage::Symlink,
        R_SETATTR => RMessage::Setattr,
        R_SETATTR_PATH => RMessage::SetattrPath,
        R_FSYNC => RMessage::Fsync,
        R_RENAME => RMessage::Rename,
        R_LINK => RMessage::Link,
        R_LERROR => RMessage::LError { errno: d.u32()? },
        other => return Err(P9Error::UnknownType(other)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip_t(msg: TMessage) {
        let bytes = encode_t(7, &msg);
        let (t, tag, body) = unframe(&bytes).unwrap();
        assert_eq!(tag, 7);
        assert_eq!(decode_t(t, body).unwrap(), msg);
    }

    #[test]
    fn tmessage_roundtrips() {
        roundtrip_t(TMessage::Version {
            msize: MSIZE,
            version: VERSION.into(),
        });
        roundtrip_t(TMessage::Attach { fid: 0 });
        roundtrip_t(TMessage::Lopen {
            fid: 3,
            path: "etc/hostname".into(),
            flags: 0,
            mode: 0o644,
        });
        roundtrip_t(TMessage::Read {
            fid: 3,
            offset: 42,
            count: 4096,
        });
        roundtrip_t(TMessage::Write {
            fid: 3,
            offset: 0,
            data: b"hello".to_vec(),
        });
        roundtrip_t(TMessage::Getattr {
            fid: u32::MAX,
            path: "etc".into(),
            nofollow: true,
        });
        roundtrip_t(TMessage::Statfs {
            fid: u32::MAX,
            path: "var/cache/apt".into(),
        });
        roundtrip_t(TMessage::Unlinkat {
            path: "tmp/x".into(),
            flags: 0x200,
        });
        roundtrip_t(TMessage::Symlink {
            target: "../lib/libc.so".into(),
            path: "lib/libc.so.6".into(),
        });
        roundtrip_t(TMessage::Setattr {
            fid: 9,
            mask: SETATTR_MODE | SETATTR_SIZE | SETATTR_ATIME | SETATTR_MTIME,
            mode: 0o755,
            uid: 1000,
            gid: 1000,
            size: 4096,
            atime_sec: 5,
            atime_nsec: 6,
            mtime_sec: 7,
            mtime_nsec: 8,
        });
        roundtrip_t(TMessage::Fsync {
            fid: 9,
            datasync: 1,
        });
        roundtrip_t(TMessage::SetattrPath {
            path: "etc/motd".into(),
            nofollow: 0,
            mask: SETATTR_MODE | SETATTR_UID,
            mode: 0o644,
            uid: 0,
            gid: u32::MAX,
            size: 0,
            atime_sec: 1,
            atime_nsec: 2,
            mtime_sec: 3,
            mtime_nsec: 4,
        });
        roundtrip_t(TMessage::Rename {
            old: "tmp/a".into(),
            new: "tmp/b".into(),
            flags: 1, // RENAME_NOREPLACE
        });
        roundtrip_t(TMessage::Link {
            old: "a".into(),
            new: "b".into(),
        });
    }

    #[test]
    fn rmessage_roundtrips() {
        for msg in [
            RMessage::Version {
                msize: MSIZE,
                version: VERSION.into(),
            },
            RMessage::Lopen {
                qid: Qid {
                    qtype: 0x80,
                    version: 0,
                    path: 1234,
                },
                iounit: MSIZE - 24,
            },
            RMessage::Read {
                data: b"data".to_vec(),
            },
            RMessage::Statfs {
                statfs: vec![0; 120],
            },
            RMessage::LError { errno: 2 },
        ] {
            let bytes = encode_r(9, &msg);
            let (t, tag, body) = unframe(&bytes).unwrap();
            assert_eq!(tag, 9);
            assert_eq!(decode_r(t, body).unwrap(), msg);
        }
    }

    #[test]
    fn truncated_frames_fail() {
        let bytes = encode_t(1, &TMessage::Attach { fid: 0 });
        assert_eq!(unframe(&bytes[..5]).unwrap_err(), P9Error::Truncated);
        let (t, _, body) = unframe(&bytes).unwrap();
        assert_eq!(decode_t(t, &body[..2]).unwrap_err(), P9Error::Truncated);
    }
}
