//! Unix control transport for persistent per-container Avisor shims.
//!
//! Linux container managers commonly retain a small shim per container so
//! the original CLI may exit while another session later requests an exec.
//! Avisor uses the same ownership boundary: a Unix `SOCK_SEQPACKET` socket
//! carries explicit request frames, and `SCM_RIGHTS` carries the requesting
//! session's stdin/stdout/stderr descriptors.
//!
//! This module is transport only. It neither opens container files nor
//! dispatches syscalls; the receiving shim forwards launch data to the
//! existing Sentry and all executable reads still go through the Gofer.

use std::ffi::CString;
use std::io;
use std::mem::size_of;
use std::os::fd::RawFd;
use std::path::{Path, PathBuf};

/// Maximum one-packet lifecycle message.
pub const MAX_PACKET: usize = 128 * 1024;
/// Protocol version carried in every public shim request.
pub const VERSION: u8 = 1;
/// Execute another process in the managed container.
pub const OP_EXEC: u8 = 1;
/// Probe whether the shim is alive.
pub const OP_PING: u8 = 2;
/// Stop the container and remove its shim.
pub const OP_DELETE: u8 = 3;

/// One decoded public exec request.
pub struct ExecRequest {
    /// Container path of the executable.
    pub program: String,
    /// Argument vector, including argv[0].
    pub argv: Vec<String>,
}

/// Encode an exec request sent by `avisor exec`.
pub fn encode_exec(program: &str, argv: &[String]) -> io::Result<Vec<u8>> {
    let mut output = vec![VERSION, OP_EXEC];
    put_string(&mut output, program)?;
    put_strings(&mut output, argv)?;
    if output.len() > MAX_PACKET {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "exec request is too large",
        ));
    }
    Ok(output)
}

/// Encode a request without a payload, such as ping or delete.
pub fn encode_operation(operation: u8) -> Vec<u8> {
    vec![VERSION, operation]
}

/// Return the opcode from a validated request header.
pub fn operation(packet: &[u8]) -> io::Result<u8> {
    if packet.len() < 2 || packet[0] != VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported lifecycle protocol",
        ));
    }
    Ok(packet[1])
}

/// Decode the command portion of an exec request.
pub fn decode_exec(packet: &[u8]) -> io::Result<ExecRequest> {
    if operation(packet)? != OP_EXEC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not an exec request",
        ));
    }
    let mut decoder = Decoder {
        bytes: packet,
        offset: 2,
    };
    let program = decoder.string()?;
    let argv = decoder.strings()?;
    if decoder.offset != packet.len() || program.is_empty() || argv.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed exec request",
        ));
    }
    Ok(ExecRequest { program, argv })
}

/// Return the default per-user directory containing managed-container
/// sockets.
pub fn runtime_dir() -> PathBuf {
    if let Some(path) = std::env::var_os("XDG_RUNTIME_DIR") {
        PathBuf::from(path).join("avisor")
    } else {
        // SAFETY: getuid has no arguments and cannot fail.
        let uid = unsafe { libc::getuid() };
        PathBuf::from(format!("/tmp/avisor-{uid}"))
    }
}

/// Validate a container ID and return its control-socket path.
///
/// IDs are deliberately filename-like: ASCII letters, digits, `_`, `-`,
/// and `.`. Slash and traversal components are rejected.
pub fn socket_path(id: &str) -> io::Result<PathBuf> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        || matches!(id, "." | "..")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "container ID must use 1-64 ASCII letters, digits, '.', '_' or '-'",
        ));
    }
    Ok(runtime_dir().join(format!("{id}.sock")))
}

/// Create, bind, and listen on a Unix sequence-packet control socket.
///
/// The caller must ensure `path` has no live owner. A stale filesystem entry
/// may be removed only after a connection probe has failed.
pub fn listen(path: &Path) -> io::Result<RawFd> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "socket has no parent"))?;
    std::fs::create_dir_all(parent)?;
    let fd = socket()?;
    let address = unix_address(path)?;
    // SAFETY: address is a fully initialized sockaddr_un and fd is owned.
    if unsafe {
        libc::bind(
            fd,
            (&address as *const libc::sockaddr_un).cast(),
            sockaddr_len(path)?,
        )
    } != 0
        || unsafe { libc::listen(fd, 16) } != 0
    {
        let error = io::Error::last_os_error();
        // SAFETY: fd is owned by this function on failure.
        unsafe {
            libc::close(fd);
        }
        return Err(error);
    }
    // The Sentry's main loop multiplexes lifecycle requests with ptrace
    // reaping, so accept must never block after the last queued client.
    // SAFETY: F_GETFL/F_SETFL operate on our live listener.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            let error = io::Error::last_os_error();
            libc::close(fd);
            return Err(error);
        }
    }
    Ok(fd)
}

/// Connect to a managed-container control socket.
pub fn connect(path: &Path) -> io::Result<RawFd> {
    let fd = socket()?;
    let address = unix_address(path)?;
    // SAFETY: address is initialized for the exact path length.
    if unsafe {
        libc::connect(
            fd,
            (&address as *const libc::sockaddr_un).cast(),
            sockaddr_len(path)?,
        )
    } != 0
    {
        let error = io::Error::last_os_error();
        // SAFETY: fd is owned by this function on failure.
        unsafe {
            libc::close(fd);
        }
        return Err(error);
    }
    Ok(fd)
}

/// Accept one control client, returning `None` when a nonblocking listener
/// has no pending connection.
pub fn accept(listener: RawFd) -> io::Result<Option<RawFd>> {
    // SAFETY: listener is a live listening Unix socket.
    let fd = unsafe { libc::accept4(listener, std::ptr::null_mut(), std::ptr::null_mut(), libc::SOCK_CLOEXEC) };
    if fd >= 0 {
        return Ok(Some(fd));
    }
    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::WouldBlock {
        Ok(None)
    } else {
        Err(error)
    }
}

/// Send one atomic packet and optional owned-descriptor copies.
///
/// `SCM_RIGHTS` duplicates each descriptor into the receiver; ownership of
/// the caller's originals is unchanged.
pub fn send_packet(fd: RawFd, bytes: &[u8], descriptors: &[RawFd]) -> io::Result<()> {
    if bytes.len() > MAX_PACKET || descriptors.len() > 4 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "control packet is too large"));
    }
    let mut iov = libc::iovec {
        iov_base: bytes.as_ptr().cast_mut().cast(),
        iov_len: bytes.len(),
    };
    let control_len = if descriptors.is_empty() {
        0
    } else {
        cmsg_space(size_of_val(descriptors))
    };
    let mut control = vec![0usize; control_len.div_ceil(size_of::<usize>())];
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    if !descriptors.is_empty() {
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = control_len;
        // SAFETY: the usize allocation gives cmsghdr alignment and contains
        // at least control_len bytes.
        unsafe {
            let header = message.msg_control.cast::<libc::cmsghdr>();
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = cmsg_len(size_of_val(descriptors));
            std::ptr::copy_nonoverlapping(
                descriptors.as_ptr(),
                header.add(1).cast::<RawFd>(),
                descriptors.len(),
            );
        }
    }
    // SAFETY: all message buffers remain alive for the syscall.
    let sent = unsafe { libc::sendmsg(fd, &message, libc::MSG_NOSIGNAL) };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    if sent as usize != bytes.len() {
        return Err(io::Error::new(io::ErrorKind::WriteZero, "short control packet"));
    }
    Ok(())
}

/// Receive one atomic packet plus up to three transferred descriptors.
///
/// The returned descriptors are owned by the caller and must be closed.
pub fn recv_packet(fd: RawFd, nonblocking: bool) -> io::Result<Option<(Vec<u8>, Vec<RawFd>)>> {
    let mut bytes = vec![0u8; MAX_PACKET];
    let control_len = cmsg_space(4 * size_of::<RawFd>());
    let mut control = vec![0usize; control_len.div_ceil(size_of::<usize>())];
    let mut iov = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = control_len;
    let flags = if nonblocking { libc::MSG_DONTWAIT } else { 0 };
    // SAFETY: writable data and ancillary buffers cover the advertised size.
    let received = unsafe { libc::recvmsg(fd, &mut message, flags | libc::MSG_CMSG_CLOEXEC) };
    if received < 0 {
        let error = io::Error::last_os_error();
        if nonblocking && error.kind() == io::ErrorKind::WouldBlock {
            return Ok(None);
        }
        return Err(error);
    }
    if received == 0 {
        return Ok(Some((Vec::new(), Vec::new())));
    }
    if message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated control packet"));
    }
    bytes.truncate(received as usize);
    let mut descriptors = Vec::new();
    if message.msg_controllen >= size_of::<libc::cmsghdr>() {
        // SAFETY: recvmsg initialized the first complete ancillary header.
        unsafe {
            let header = message.msg_control.cast::<libc::cmsghdr>();
            if (*header).cmsg_level == libc::SOL_SOCKET && (*header).cmsg_type == libc::SCM_RIGHTS {
                let payload = (*header).cmsg_len.saturating_sub(cmsg_len(0));
                let count = payload / size_of::<RawFd>();
                let data = header.add(1).cast::<RawFd>();
                for index in 0..count.min(4) {
                    descriptors.push(*data.add(index));
                }
            }
        }
    }
    Ok(Some((bytes, descriptors)))
}

fn socket() -> io::Result<RawFd> {
    // SAFETY: no pointer arguments; returned fd is owned.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(fd)
    }
}

fn put_strings(output: &mut Vec<u8>, strings: &[String]) -> io::Result<()> {
    let count = u32::try_from(strings.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too many arguments"))?;
    output.extend_from_slice(&count.to_le_bytes());
    for string in strings {
        put_string(output, string)?;
    }
    Ok(())
}

fn put_string(output: &mut Vec<u8>, string: &str) -> io::Result<()> {
    let length = u32::try_from(string.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "argument is too large"))?;
    output.extend_from_slice(&length.to_le_bytes());
    output.extend_from_slice(string.as_bytes());
    Ok(())
}

struct Decoder<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl Decoder<'_> {
    fn word(&mut self) -> io::Result<u32> {
        let end = self
            .offset
            .checked_add(4)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "request overflow"))?;
        let bytes = self
            .bytes
            .get(self.offset..end)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short request"))?;
        self.offset = end;
        Ok(u32::from_le_bytes(
            bytes
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad request word"))?,
        ))
    }

    fn string(&mut self) -> io::Result<String> {
        let length = self.word()? as usize;
        let end = self
            .offset
            .checked_add(length)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "request overflow"))?;
        let bytes = self
            .bytes
            .get(self.offset..end)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short string"))?;
        self.offset = end;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "request is not UTF-8"))
    }

    fn strings(&mut self) -> io::Result<Vec<String>> {
        let count = self.word()? as usize;
        if count > 4096 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too many arguments",
            ));
        }
        (0..count).map(|_| self.string()).collect()
    }
}

fn unix_address(path: &Path) -> io::Result<libc::sockaddr_un> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    let _ = CString::new(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "socket path contains NUL"))?;
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    if bytes.len() >= address.sun_path.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "socket path is too long"));
    }
    for (dst, src) in address.sun_path.iter_mut().zip(bytes) {
        *dst = *src as libc::c_char;
    }
    Ok(address)
}

fn sockaddr_len(path: &Path) -> io::Result<libc::socklen_t> {
    use std::os::unix::ffi::OsStrExt;
    let length = size_of::<libc::sa_family_t>() + path.as_os_str().as_bytes().len() + 1;
    libc::socklen_t::try_from(length)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "socket address is too long"))
}

const fn cmsg_align(length: usize) -> usize {
    let alignment = size_of::<usize>();
    (length + alignment - 1) & !(alignment - 1)
}

const fn cmsg_len(payload: usize) -> usize {
    cmsg_align(size_of::<libc::cmsghdr>()) + payload
}

const fn cmsg_space(payload: usize) -> usize {
    cmsg_align(size_of::<libc::cmsghdr>()) + cmsg_align(payload)
}
