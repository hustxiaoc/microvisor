//! Socket ABI: address families, socket types, `sockaddr_in` wire format,
//! and the `pollfd` structure — the pieces the socket syscalls exchange with
//! the sandbox. Stage 15 adds `AF_UNIX` for Sentry-resident local socket
//! pairs; pathname addresses arrive in a later increment.
//!
//! `struct sockaddr_in` (`uapi/linux/in.h`) is 16 bytes:
//! `[family u16 LE][port u16 BE][addr u32 BE][zero u64]`. Ports and
//! addresses are in *network* byte order — the classic source of confused
//! debugging, so the parse/serialize helpers below do the conversion in
//! exactly one place.

/// `AF_UNIX` / `AF_LOCAL` (`uapi/linux/socket.h`).
pub const AF_UNIX: u16 = 1;
/// `AF_INET` (`uapi/linux/socket.h`).
pub const AF_INET: u16 = 2;
/// `AF_INET6` — recognized so we can refuse it precisely (`EAFNOSUPPORT`).
pub const AF_INET6: u16 = 10;
/// `SOCK_STREAM` (TCP).
pub const SOCK_STREAM: i32 = 1;
/// `SOCK_DGRAM` (UDP).
pub const SOCK_DGRAM: i32 = 2;
/// Type-flag mask: `SOCK_NONBLOCK`/`SOCK_CLOEXEC` ride along in the type arg.
pub const SOCK_TYPE_MASK: i32 = 0xf;
/// `SOL_SOCKET` (`uapi/asm-generic/socket.h`).
pub const SOL_SOCKET: i32 = 1;
/// `SO_ERROR` / `SO_TYPE` option numbers.
pub const SO_ERROR: i32 = 4;
pub const SO_TYPE: i32 = 3;

/// `POLLIN`/`POLLOUT`/`POLLERR`/`POLLHUP`/`POLLNVAL` (`uapi/asm-generic/poll.h`).
pub const POLLIN: i16 = 0x001;
pub const POLLOUT: i16 = 0x004;
pub const POLLERR: i16 = 0x008;
pub const POLLHUP: i16 = 0x010;
pub const POLLNVAL: i16 = 0x020;

/// A parsed IPv4 socket address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockAddrIn {
    /// IPv4 address, host byte order.
    pub ip: std::net::Ipv4Addr,
    /// Port, host byte order.
    pub port: u16,
}

/// Errors from parsing a sandbox-provided sockaddr.
#[derive(Debug, PartialEq, Eq)]
pub enum SockAddrError {
    /// Buffer shorter than `sockaddr_in`.
    TooShort,
    /// Not AF_INET (we recognize AF_INET6 to refuse it by name).
    UnsupportedFamily(u16),
}

/// Parse a `sockaddr` copied out of the sandbox.
pub fn parse_sockaddr_in(bytes: &[u8]) -> Result<SockAddrIn, SockAddrError> {
    if bytes.len() < 16 {
        return Err(SockAddrError::TooShort);
    }
    let family = u16::from_le_bytes([bytes[0], bytes[1]]);
    if family != AF_INET {
        return Err(SockAddrError::UnsupportedFamily(family));
    }
    let port = u16::from_be_bytes([bytes[2], bytes[3]]);
    let ip = std::net::Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
    Ok(SockAddrIn { ip, port })
}

/// Serialize a `sockaddr_in` for writing back into the sandbox
/// (getsockname/getpeername/recvfrom/accept).
pub fn serialize_sockaddr_in(addr: &SockAddrIn) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..2].copy_from_slice(&AF_INET.to_le_bytes());
    out[2..4].copy_from_slice(&addr.port.to_be_bytes());
    out[4..8].copy_from_slice(&addr.ip.octets());
    out
}

/// One `struct pollfd` (8 bytes): `[fd i32][events i16][revents i16]`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PollFd {
    /// The fd (negative fds are ignored, per POSIX).
    pub fd: i32,
    /// Requested events.
    pub events: i16,
    /// Returned events (we fill this).
    pub revents: i16,
}

/// Parse `nfds` pollfd records from sandbox bytes (8 bytes each).
pub fn parse_pollfds(bytes: &[u8]) -> Vec<PollFd> {
    bytes
        .chunks_exact(8)
        .map(|c| PollFd {
            fd: i32::from_le_bytes([c[0], c[1], c[2], c[3]]),
            events: i16::from_le_bytes([c[4], c[5]]),
            revents: i16::from_le_bytes([c[6], c[7]]),
        })
        .collect()
}

/// Serialize pollfds back for the sandbox.
pub fn serialize_pollfds(fds: &[PollFd]) -> Vec<u8> {
    let mut out = Vec::with_capacity(fds.len() * 8);
    for f in fds {
        out.extend_from_slice(&f.fd.to_le_bytes());
        out.extend_from_slice(&f.events.to_le_bytes());
        out.extend_from_slice(&f.revents.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sockaddr_roundtrip() {
        let a = SockAddrIn {
            ip: std::net::Ipv4Addr::new(10, 0, 0, 1),
            port: 8080,
        };
        let bytes = serialize_sockaddr_in(&a);
        assert_eq!(parse_sockaddr_in(&bytes).unwrap(), a);
        // Port must be big-endian on the wire.
        assert_eq!(&bytes[2..4], &8080u16.to_be_bytes());
    }

    #[test]
    fn sockaddr_rejects() {
        assert_eq!(parse_sockaddr_in(&[0u8; 8]).unwrap_err(), SockAddrError::TooShort);
        let mut b = [0u8; 16];
        b[0..2].copy_from_slice(&AF_INET6.to_le_bytes());
        assert_eq!(
            parse_sockaddr_in(&b).unwrap_err(),
            SockAddrError::UnsupportedFamily(AF_INET6)
        );
    }

    #[test]
    fn pollfd_roundtrip() {
        let fds = vec![PollFd {
            fd: 3,
            events: POLLIN,
            revents: 0,
        }];
        let bytes = serialize_pollfds(&fds);
        let back = parse_pollfds(&bytes);
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].fd, 3);
        assert_eq!(back[0].events, POLLIN);
    }
}
