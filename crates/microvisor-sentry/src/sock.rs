//! Socket syscall handlers and `poll`/`ppoll` — Stage 3's second `impl
//! Kernel` block (the fields live in `crate::handlers`).
//!
//! The mapping from Linux socket calls to the netstack mirrors what gVisor's
//! `pkg/sentry/socket` does: the syscall layer owns *fd semantics* (states,
//! non-blocking flags, `SO_ERROR`), while the stack below owns *protocol
//! semantics* (handshakes, retransmission, buffers). Each handler therefore
//! has two halves: validate/translate at the fd layer, then drive the
//! netstack — possibly blocking inside the drive loop for blocking sockets.
//!
//! Documented simplifications:
//! - `listen(backlog)` ignores the backlog: smoltcp queues one pending
//!   connection per listening socket.
//! - `setsockopt` accepts everything as a no-op (programs set options
//!   optimistically); `getsockopt` implements `SO_ERROR` and `SO_TYPE` and
//!   refuses the rest with `ENOPROTOOPT`.
//! - `sendmsg`/`recvmsg` support iovecs and addresses but no ancillary data
//!   (`EOPNOTSUPP` when `msg_controllen != 0`).
//! - `poll` on regular files reports immediately ready, per POSIX.

use std::time::{Duration, Instant};

use microvisor_abi::errno;
use microvisor_abi::socket::{
    self, AF_INET, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT, SOCK_DGRAM, SOCK_STREAM,
    SOCK_TYPE_MASK, SockAddrIn,
};
use microvisor_netstack::{NetStack, TcpRecv};

use crate::child_mem;
use crate::fs::{FdEntry, SockKind, SockState, SocketEntry};
use crate::handlers::Kernel;
use crate::seccomp::Response;
use crate::trace;

/// `SOCK_NONBLOCK` (`asm-generic/socket.h`): may ride in socket()'s type arg.
const SOCK_NONBLOCK: i32 = 0o4000;
/// `MSG_DONTWAIT` (`linux/socket.h`).
const MSG_DONTWAIT: i32 = 0x40;
/// Default cap for one blocking connect (Linux would retry for ~2 minutes;
/// a sandbox tool should fail faster).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// Fetch the socket entry for `fd` mutably, or return the errno to send.
macro_rules! socket_entry {
    ($fs:expr, $fd:expr) => {
        match $fs.get_mut($fd) {
            Some(FdEntry::Socket(s)) => s,
            Some(_) => return Response::ReturnErrno(errno::ENOTSOCK),
            None => return Response::ReturnErrno(errno::EBADF),
        }
    };
}

/// Run `f` with the netstack, or fail with EAFNOSUPPORT when the sandbox was
/// started without `--net` (there is no stack to own the socket).
macro_rules! with_net {
    ($self:expr, $f:expr) => {{
        let mut guard = $self.net.lock().unwrap();
        match guard.as_mut() {
            Some(ns) => $f(ns),
            None => {
                trace!("socket op without --net -> EAFNOSUPPORT");
                return Response::ReturnErrno(errno::EAFNOSUPPORT);
            }
        }
    }};
}

impl Kernel {
    /// `socket(domain, type, protocol)` — `man 2 socket`. AF_INET only.
    pub(crate) fn sys_socket(&self, domain: u64, ty: u64, _protocol: u64) -> Response {
        let ty = ty as i32;
        if domain as u32 as u16 != AF_INET {
            trace!("socket(domain={domain}) -> EAFNOSUPPORT (AF_INET only)");
            return Response::ReturnErrno(errno::EAFNOSUPPORT);
        }
        let nonblocking = ty & SOCK_NONBLOCK != 0;
        let kind = match ty & SOCK_TYPE_MASK {
            SOCK_STREAM => SockKind::Tcp,
            SOCK_DGRAM => SockKind::Udp,
            _ => return Response::ReturnErrno(errno::ESOCKTNOSUPPORT),
        };
        let handle = with_net!(self, |ns: &mut NetStack| {
            Ok(match kind {
                SockKind::Tcp => ns.tcp_open(),
                SockKind::Udp => ns.udp_open(),
            })
        });
        let handle = match handle {
            Ok(h) => h,
            Err(e) => return Response::ReturnErrno(e),
        };
        let fd = self.fs.lock().unwrap().install(FdEntry::Socket(SocketEntry {
            handle,
            kind,
            state: SockState::Fresh,
            peer: None,
            pending_error: 0,
            nonblocking,
        }));
        trace!("socket({kind:?}) -> fd {fd}");
        Response::ReturnValue(i64::from(fd))
    }

    /// `bind(sockfd, addr, len)` — `man 2 bind`.
    pub(crate) fn sys_bind(&self, fd: u64, addr: u64, len: u64) -> Response {
        let fd = fd as u32 as i32;
        let sa = match self.read_sockaddr(addr, len) {
            Ok(sa) => sa,
            Err(e) => return Response::ReturnErrno(e),
        };
        let mut fs = self.fs.lock().unwrap();
        let entry = socket_entry!(fs, fd);
        if entry.state != SockState::Fresh {
            return Response::ReturnErrno(errno::EINVAL);
        }
        match entry.kind {
            SockKind::Tcp => {
                // TCP bind only records the port; smoltcp binds at listen().
                entry.state = SockState::Bound(sa.port);
                Response::ReturnValue(0)
            }
            SockKind::Udp => {
                let handle = entry.handle;
                drop(fs);
                let r = with_net!(self, |ns: &mut NetStack| ns
                    .udp_bind(handle, sa.port)
                    .map(|_| ()));
                if let Err(e) = r {
                    return Response::ReturnErrno(e);
                }
                let mut fs = self.fs.lock().unwrap();
                if let Some(FdEntry::Socket(e)) = fs.get_mut(fd) {
                    e.state = SockState::Connected;
                }
                trace!("bind(udp, port={})", sa.port);
                Response::ReturnValue(0)
            }
        }
    }

    /// `listen(sockfd, backlog)` — `man 2 listen`. Backlog is ignored
    /// (smoltcp queues one pending connection; documented).
    pub(crate) fn sys_listen(&self, fd: u64, _backlog: u64) -> Response {
        let fd = fd as u32 as i32;
        let mut fs = self.fs.lock().unwrap();
        let entry = socket_entry!(fs, fd);
        if entry.kind != SockKind::Tcp {
            return Response::ReturnErrno(errno::EOPNOTSUPP);
        }
        let port = match entry.state {
            SockState::Fresh => 0, // listen without bind: ephemeral
            SockState::Bound(p) => p,
            _ => return Response::ReturnErrno(errno::EINVAL),
        };
        let handle = entry.handle;
        drop(fs);
        let r = with_net!(self, |ns: &mut NetStack| {
            if port == 0 {
                // Ephemeral: pick via the UDP-style allocator by binding a
                // throwaway... simpler: netstack listens on an ephemeral port
                // we choose here.
                let p = 49152 + (std::process::id() % 1000) as u16;
                ns.tcp_listen(handle, p)
            } else {
                ns.tcp_listen(handle, port)
            }
        });
        if let Err(e) = r {
            return Response::ReturnErrno(e);
        }
        let mut fs = self.fs.lock().unwrap();
        if let Some(FdEntry::Socket(e)) = fs.get_mut(fd) {
            e.state = SockState::Listening;
        }
        trace!("listen(fd={fd}, port={port})");
        Response::ReturnValue(0)
    }

    /// `connect(sockfd, addr, len)` — `man 2 connect`.
    pub(crate) fn sys_connect(&self, fd: u64, addr: u64, len: u64) -> Response {
        let fd = fd as u32 as i32;
        let sa = match self.read_sockaddr(addr, len) {
            Ok(sa) => sa,
            Err(e) => return Response::ReturnErrno(e),
        };
        let mut fs = self.fs.lock().unwrap();
        let entry = socket_entry!(fs, fd);
        let (handle, kind, nonblocking) = (entry.handle, entry.kind, entry.nonblocking);
        match kind {
            SockKind::Udp => {
                // UDP connect is local bookkeeping: record the default peer.
                entry.peer = Some(sa);
                entry.state = SockState::Connected;
                Response::ReturnValue(0)
            }
            SockKind::Tcp => {
                drop(fs);
                if nonblocking {
                    let r = with_net!(self, |ns: &mut NetStack| ns.tcp_connect_start(handle, sa.ip, sa.port));
                    return match r {
                        Ok(()) => {
                            let mut fs = self.fs.lock().unwrap();
                            if let Some(FdEntry::Socket(e)) = fs.get_mut(fd) {
                                e.state = SockState::Connecting;
                            }
                            Response::ReturnErrno(errno::EINPROGRESS)
                        }
                        Err(e) => Response::ReturnErrno(e),
                    };
                }
                let deadline = Some(Instant::now() + CONNECT_TIMEOUT);
                let r = with_net!(self, |ns: &mut NetStack| {
                    ns.tcp_connect(handle, sa.ip, sa.port, deadline)
                });
                match r {
                    Ok(()) => {
                        let mut fs = self.fs.lock().unwrap();
                        if let Some(FdEntry::Socket(e)) = fs.get_mut(fd) {
                            e.state = SockState::Connected;
                        }
                        trace!("connect(fd={fd}, {sa:?}) -> ok");
                        Response::ReturnValue(0)
                    }
                    Err(e) => {
                        trace!("connect(fd={fd}, {sa:?}) -> errno {e}");
                        Response::ReturnErrno(e)
                    }
                }
            }
        }
    }

    /// `accept(sockfd, addr, len)` — `man 2 accept`.
    ///
    /// smoltcp's listening socket *becomes* the connection, so accepting
    /// means: hand the established socket to the new fd, and install a fresh
    /// listener on the same port for the next client.
    pub(crate) fn sys_accept(&self, fd: u64, addr: u64, addr_len: u64) -> Response {
        let fd = fd as u32 as i32;
        let mut fs = self.fs.lock().unwrap();
        let entry = socket_entry!(fs, fd);
        if entry.kind != SockKind::Tcp || entry.state != SockState::Listening {
            return Response::ReturnErrno(errno::EINVAL);
        }
        let (handle, nonblocking) = (entry.handle, entry.nonblocking);
        drop(fs);

        let deadline = if nonblocking {
            Some(Instant::now()) // poll once, then EAGAIN
        } else {
            None
        };
        let r = with_net!(self, |ns: &mut NetStack| ns.tcp_accept_wait(handle, deadline));
        if let Err(e) = r {
            return Response::ReturnErrno(if nonblocking { errno::EAGAIN } else { e });
        }

        // The listener is now the connection. Swap in a fresh listener.
        let mut net = self.net.lock().unwrap();
        let ns = net.as_mut().unwrap(); // with_net! above established Some
        let (local, remote) = ns.tcp_endpoints(handle);
        let local_port = local.map(|(_, p)| p).unwrap_or(0);
        let new_listener = ns.tcp_open();
        if let Err(e) = ns.tcp_listen(new_listener, local_port) {
            return Response::ReturnErrno(e);
        }
        drop(net);

        // Repoint the listening fd at the fresh listener; the established
        // handle moves to a brand-new fd.
        let mut fs = self.fs.lock().unwrap();
        if let Some(FdEntry::Socket(e)) = fs.get_mut(fd) {
            e.handle = new_listener;
        }
        let conn_fd = fs.install(FdEntry::Socket(SocketEntry {
            handle,
            kind: SockKind::Tcp,
            state: SockState::Connected,
            peer: None,
            pending_error: 0,
            nonblocking: false,
        }));
        drop(fs);

        // Fill the peer address if the caller asked for it.
        if addr != 0
            && let Some((std::net::IpAddr::V4(v4), port)) = remote
        {
            let bytes = socket::serialize_sockaddr_in(&SockAddrIn { ip: v4, port });
            let n = (addr_len as usize).min(16);
            if let Err(e) = child_mem::write(self.child_pid, addr, &bytes[..n]) {
                return Response::ReturnErrno(errno_of(&e));
            }
            let _ = child_mem::write(self.child_pid, addr_len, &(n as u32).to_le_bytes());
        }
        trace!("accept(fd={fd}) -> fd {conn_fd}");
        Response::ReturnValue(i64::from(conn_fd))
    }

    /// `sendto(sockfd, buf, len, flags, dest, destlen)` — `man 2 sendto`.
    pub(crate) fn sys_sendto(
        &self,
        fd: u64,
        buf: u64,
        len: u64,
        flags: u64,
        dest: u64,
        destlen: u64,
    ) -> Response {
        let fd = fd as u32 as i32;
        let data = match child_mem::read(self.child_pid, buf, len) {
            Ok(d) => d,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        let dest = if dest != 0 {
            match self.read_sockaddr(dest, destlen) {
                Ok(sa) => Some(sa),
                Err(e) => return Response::ReturnErrno(e),
            }
        } else {
            None
        };
        let _ = flags; // MSG_* flags other than DONTWAIT are not modeled yet

        let mut fs = self.fs.lock().unwrap();
        let entry = socket_entry!(fs, fd);
        let (handle, kind, peer) = (entry.handle, entry.kind, entry.peer);
        drop(fs);
        match kind {
            SockKind::Tcp => {
                if dest.is_some() {
                    return Response::ReturnErrno(errno::EISCONN);
                }
                let deadline = if entry_nonblocking(self, fd) {
                    Some(Instant::now())
                } else {
                    None
                };
                with_net!(self, |ns: &mut NetStack| ns.tcp_send(handle, &data, deadline))
                    .map_or_else(
                        |e| Response::ReturnErrno(if e == libc::ETIMEDOUT { errno::EAGAIN } else { e }),
                        |n| Response::ReturnValue(n as i64),
                    )
            }
            SockKind::Udp => {
                let Some(sa) = dest.or(peer) else {
                    return Response::ReturnErrno(errno::ENOTCONN);
                };
                with_net!(self, |ns: &mut NetStack| ns.udp_send_to(handle, &data, sa.ip, sa.port))
                    .map_or_else(
                        Response::ReturnErrno,
                        |n| Response::ReturnValue(n as i64),
                    )
            }
        }
    }

    /// `recvfrom(sockfd, buf, len, flags, src, srclen)` — `man 2 recvfrom`.
    pub(crate) fn sys_recvfrom(
        &self,
        fd: u64,
        buf: u64,
        len: u64,
        flags: u64,
        src: u64,
        srclen: u64,
    ) -> Response {
        let fd = fd as u32 as i32;
        let dontwait = flags as i32 & MSG_DONTWAIT != 0;
        let mut fs = self.fs.lock().unwrap();
        let entry = socket_entry!(fs, fd);
        let (handle, kind, nonblocking) = (entry.handle, entry.kind, entry.nonblocking);
        drop(fs);
        let nonblocking = nonblocking || dontwait;

        match kind {
            SockKind::Tcp => {
                let deadline = if nonblocking { Some(Instant::now()) } else { None };
                let r = with_net!(self, |ns: &mut NetStack| ns.tcp_recv(handle, len as usize, deadline));
                match r {
                    Ok(TcpRecv::Data(data)) => match child_mem::write(self.child_pid, buf, &data) {
                        Ok(()) => Response::ReturnValue(data.len() as i64),
                        Err(e) => Response::ReturnErrno(errno_of(&e)),
                    },
                    Ok(TcpRecv::Eof) => Response::ReturnValue(0),
                    Err(e) => Response::ReturnErrno(if e == libc::ETIMEDOUT { errno::EAGAIN } else { e }),
                }
            }
            SockKind::Udp => {
                let deadline = if nonblocking { Some(Instant::now()) } else { None };
                let r = with_net!(self, |ns: &mut NetStack| ns.udp_recv_from(handle, len as usize, deadline));
                match r {
                    Ok((data, ip, port)) => {
                        if let Err(e) = child_mem::write(self.child_pid, buf, &data) {
                            return Response::ReturnErrno(errno_of(&e));
                        }
                        if src != 0 {
                            let bytes =
                                socket::serialize_sockaddr_in(&SockAddrIn { ip, port });
                            let n = (srclen as usize).min(16);
                            if let Err(e) = child_mem::write(self.child_pid, src, &bytes[..n]) {
                                return Response::ReturnErrno(errno_of(&e));
                            }
                            let _ = child_mem::write(
                                self.child_pid,
                                srclen,
                                &(n as u32).to_le_bytes(),
                            );
                        }
                        Response::ReturnValue(data.len() as i64)
                    }
                    Err(e) => Response::ReturnErrno(if e == libc::ETIMEDOUT { errno::EAGAIN } else { e }),
                }
            }
        }
    }

    /// `sendmsg(sockfd, msghdr, flags)` — `man 2 sendmsg`. Iovecs and the
    /// destination are supported; ancillary data is refused (`EOPNOTSUPP`).
    pub(crate) fn sys_sendmsg(&self, fd: u64, msg: u64, flags: u64) -> Response {
        let hdr = match child_mem::read(self.child_pid, msg, 56) {
            Ok(h) => h,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        let name = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
        let namelen = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as u64;
        let iov = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
        let iovlen = u64::from_le_bytes(hdr[24..32].try_into().unwrap());
        let controllen = u64::from_le_bytes(hdr[40..48].try_into().unwrap());
        if controllen > 0 {
            trace!("sendmsg with ancillary data -> EOPNOTSUPP");
            return Response::ReturnErrno(errno::EOPNOTSUPP);
        }
        // Gather the iovecs into one buffer, then reuse the sendto path via
        // a scratch write into... simplest: gather and call the socket send
        // logic directly by re-dispatching with a temporary child buffer is
        // overkill — we inline the gather and call sys_sendto's core by
        // writing the data to a bounce buffer in the CHILD is NOT needed:
        // we already have the bytes, so we re-implement the small dispatch.
        let mut data = Vec::new();
        let raw = match child_mem::read(self.child_pid, iov, iovlen.min(1024) * 16) {
            Ok(d) => d,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        for c in raw.chunks_exact(16) {
            let base = u64::from_le_bytes(c[0..8].try_into().unwrap());
            let l = u64::from_le_bytes(c[8..16].try_into().unwrap());
            match child_mem::read(self.child_pid, base, l) {
                Ok(d) => data.extend_from_slice(&d),
                Err(e) => return Response::ReturnErrno(errno_of(&e)),
            }
        }
        self.send_bytes(fd as u32 as i32, data, flags as i32, name, namelen)
    }

    /// `recvmsg(sockfd, msghdr, flags)` — `man 2 recvmsg`. Iovecs are filled
    /// in order; `msg_flags` is set to 0; no ancillary data is produced.
    pub(crate) fn sys_recvmsg(&self, fd: u64, msg: u64, flags: u64) -> Response {
        let hdr = match child_mem::read(self.child_pid, msg, 56) {
            Ok(h) => h,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        let name = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
        let iov = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
        let iovlen = (u64::from_le_bytes(hdr[24..32].try_into().unwrap())).min(1024) as usize;

        // Total capacity across the iovecs.
        let raw = match child_mem::read(self.child_pid, iov, (iovlen * 16) as u64) {
            Ok(d) => d,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        let mut cap = 0u64;
        for c in raw.chunks_exact(16) {
            cap += u64::from_le_bytes(c[8..16].try_into().unwrap());
        }

        // Receive once (up to capacity) via the recvfrom path, into a bounce
        // region we control: receive into our own Vec via the netstack.
        let fd32 = fd as u32 as i32;
        let mut fs = self.fs.lock().unwrap();
        let entry = socket_entry!(fs, fd32);
        let (handle, kind, nonblocking) = (entry.handle, entry.kind, entry.nonblocking);
        drop(fs);
        let dontwait = flags as i32 & MSG_DONTWAIT != 0 || nonblocking;
        let deadline = if dontwait { Some(Instant::now()) } else { None };

        let (data, from): (Vec<u8>, Option<SockAddrIn>) = match kind {
            SockKind::Tcp => {
                let r = with_net!(self, |ns: &mut NetStack| ns.tcp_recv(handle, cap as usize, deadline));
                match r {
                    Ok(TcpRecv::Data(d)) => (d, None),
                    Ok(TcpRecv::Eof) => (Vec::new(), None),
                    Err(e) => {
                        return Response::ReturnErrno(if e == libc::ETIMEDOUT {
                            errno::EAGAIN
                        } else {
                            e
                        })
                    }
                }
            }
            SockKind::Udp => {
                let r = with_net!(self, |ns: &mut NetStack| ns.udp_recv_from(handle, cap as usize, deadline));
                match r {
                    Ok((d, ip, port)) => (d, Some(SockAddrIn { ip, port })),
                    Err(e) => {
                        return Response::ReturnErrno(if e == libc::ETIMEDOUT {
                            errno::EAGAIN
                        } else {
                            e
                        })
                    }
                }
            }
        };

        // Scatter into the iovecs.
        let mut off = 0usize;
        for c in raw.chunks_exact(16) {
            if off >= data.len() {
                break;
            }
            let base = u64::from_le_bytes(c[0..8].try_into().unwrap());
            let l = u64::from_le_bytes(c[8..16].try_into().unwrap()) as usize;
            let n = l.min(data.len() - off);
            if let Err(e) = child_mem::write(self.child_pid, base, &data[off..off + n]) {
                return Response::ReturnErrno(errno_of(&e));
            }
            off += n;
        }
        // Update msg_name (UDP source), msg_flags = 0, msg_controllen = 0.
        if name != 0
            && let Some(sa) = from
        {
            let bytes = socket::serialize_sockaddr_in(&sa);
            let namelen = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize;
            let n = namelen.min(16);
            let _ = child_mem::write(self.child_pid, name, &bytes[..n]);
            let _ = child_mem::write(self.child_pid, msg + 8, &(n as u32).to_le_bytes());
        }
        let _ = child_mem::write(self.child_pid, msg + 48, &0i32.to_le_bytes()); // msg_flags
        let _ = child_mem::write(self.child_pid, msg + 40, &0u64.to_le_bytes()); // msg_controllen
        Response::ReturnValue(off as i64)
    }

    /// Shared tail of sendmsg: destination + gathered bytes.
    fn send_bytes(&self, fd: i32, data: Vec<u8>, flags: i32, name: u64, namelen: u64) -> Response {
        let dest = if name != 0 {
            match self.read_sockaddr(name, namelen) {
                Ok(sa) => Some(sa),
                Err(e) => return Response::ReturnErrno(e),
            }
        } else {
            None
        };
        let mut fs = self.fs.lock().unwrap();
        let entry = socket_entry!(fs, fd);
        let (handle, kind, peer) = (entry.handle, entry.kind, entry.peer);
        drop(fs);
        match kind {
            SockKind::Tcp => {
                let deadline = if flags & MSG_DONTWAIT != 0 || entry_nonblocking(self, fd) {
                    Some(Instant::now())
                } else {
                    None
                };
                with_net!(self, |ns: &mut NetStack| ns.tcp_send(handle, &data, deadline))
                    .map_or_else(
                        |e| Response::ReturnErrno(if e == libc::ETIMEDOUT { errno::EAGAIN } else { e }),
                        |n| Response::ReturnValue(n as i64),
                    )
            }
            SockKind::Udp => {
                let Some(sa) = dest.or(peer) else {
                    return Response::ReturnErrno(errno::ENOTCONN);
                };
                with_net!(self, |ns: &mut NetStack| ns.udp_send_to(handle, &data, sa.ip, sa.port))
                    .map_or_else(
                        Response::ReturnErrno,
                        |n| Response::ReturnValue(n as i64),
                    )
            }
        }
    }

    /// `shutdown(sockfd, how)` — `man 2 shutdown`. SHUT_WR/SHUT_RDWR send
    /// FIN; SHUT_RD is a local no-op at this stage (documented).
    pub(crate) fn sys_shutdown(&self, fd: u64, how: u64) -> Response {
        let fd = fd as u32 as i32;
        let mut fs = self.fs.lock().unwrap();
        let entry = socket_entry!(fs, fd);
        if entry.kind != SockKind::Tcp {
            return Response::ReturnErrno(errno::ENOTCONN);
        }
        let handle = entry.handle;
        drop(fs);
        if how == 1 || how == 2 {
            // SHUT_WR or SHUT_RDWR: orderly FIN. Errors are impossible to
            // report meaningfully from shutdown's simple contract here.
            let _ = with_net!(self, |ns: &mut NetStack| -> Result<(), i32> {
                ns.tcp_close(handle);
                Ok(())
            });
        }
        Response::ReturnValue(0)
    }

    /// `getsockname`/`getpeername(sockfd, addr, len)` — `man 2 getsockname`.
    pub(crate) fn sys_getsockname(&self, fd: u64, addr: u64, len_ptr: u64, peer: bool) -> Response {
        let fd = fd as u32 as i32;
        let mut fs = self.fs.lock().unwrap();
        let entry = socket_entry!(fs, fd);
        let (handle, kind, state, stored_peer) = (entry.handle, entry.kind, entry.state, entry.peer);
        drop(fs);

        let result: Option<SockAddrIn> = match kind {
            SockKind::Udp => {
                if peer {
                    stored_peer
                } else {
                    let mut net = self.net.lock().unwrap();
                    net.as_mut().and_then(|ns| {
                        ns.udp_local_port(handle).map(|p| SockAddrIn {
                            ip: std::net::Ipv4Addr::UNSPECIFIED,
                            port: p,
                        })
                    })
                }
            }
            SockKind::Tcp => {
                let mut net = self.net.lock().unwrap();
                let Some(ns) = net.as_mut() else {
                    return Response::ReturnErrno(errno::EAFNOSUPPORT);
                };
                let (local, remote) = ns.tcp_endpoints(handle);
                let ep = if peer { remote } else { local };
                ep.and_then(|(ip, port)| match ip {
                    std::net::IpAddr::V4(v4) => Some(SockAddrIn { ip: v4, port }),
                    _ => None,
                })
                .or(if peer || state == SockState::Fresh {
                    None
                } else {
                    Some(SockAddrIn {
                        ip: std::net::Ipv4Addr::UNSPECIFIED,
                        port: 0,
                    })
                })
            }
        };
        let sa = match result {
            Some(sa) => sa,
            None => return Response::ReturnErrno(errno::ENOTCONN),
        };
        let bytes = socket::serialize_sockaddr_in(&sa);
        // Read the caller's buffer size, write min(len, 16), store back 16.
        let cap = match child_mem::read(self.child_pid, len_ptr, 4) {
            Ok(b) => u32::from_le_bytes(b[0..4].try_into().unwrap()) as usize,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        let n = cap.min(16);
        if let Err(e) = child_mem::write(self.child_pid, addr, &bytes[..n]) {
            return Response::ReturnErrno(errno_of(&e));
        }
        let _ = child_mem::write(self.child_pid, len_ptr, &16u32.to_le_bytes());
        Response::ReturnValue(0)
    }

    /// `setsockopt` — accepted as no-ops (documented above).
    pub(crate) fn sys_setsockopt(
        &self,
        fd: u64,
        _level: u64,
        _optname: u64,
        _optval: u64,
        _optlen: u64,
    ) -> Response {
        let fd = fd as u32 as i32;
        let fs = self.fs.lock().unwrap();
        if !matches!(fs.get(fd), Some(FdEntry::Socket(_))) {
            return Response::ReturnErrno(errno::EBADF);
        }
        trace!("setsockopt(fd={fd}) -> no-op (documented)");
        Response::ReturnValue(0)
    }

    /// `getsockopt` — `SO_ERROR` (returns and clears pending errors, the
    /// non-blocking-connect completion channel) and `SO_TYPE`.
    pub(crate) fn sys_getsockopt(
        &self,
        fd: u64,
        level: u64,
        optname: u64,
        optval: u64,
        optlen: u64,
    ) -> Response {
        let fd = fd as u32 as i32;
        if level as i32 != socket::SOL_SOCKET {
            return Response::ReturnErrno(errno::ENOPROTOOPT);
        }
        let value: i32 = match optname as i32 {
            socket::SO_ERROR => {
                // Snapshot what we need without holding the lock across the
                // netstack call.
                let (kind_state, handle) = {
                    let fs = self.fs.lock().unwrap();
                    match fs.get(fd) {
                        Some(FdEntry::Socket(s)) => (s.state, Some(s.handle)),
                        Some(_) => return Response::ReturnErrno(errno::ENOTSOCK),
                        None => return Response::ReturnErrno(errno::EBADF),
                    }
                };
                if kind_state == SockState::Connecting {
                    let handle = handle.unwrap();
                    let status: Result<Option<Result<(), i32>>, i32> =
                        with_net!(self, |ns: &mut NetStack| Ok(ns.tcp_connect_status(handle)));
                    let mut fs = self.fs.lock().unwrap();
                    let entry = socket_entry!(fs, fd);
                    match status {
                        Ok(Some(Ok(()))) => entry.state = SockState::Connected,
                        Ok(Some(Err(e))) => entry.pending_error = e,
                        _ => {} // still in progress: SO_ERROR reads 0
                    }
                    entry.pending_error
                } else {
                    let mut fs = self.fs.lock().unwrap();
                    let entry = socket_entry!(fs, fd);
                    let e = entry.pending_error;
                    entry.pending_error = 0; // SO_ERROR clears on read
                    e
                }
            }
            socket::SO_TYPE => {
                let fs = self.fs.lock().unwrap();
                match fs.get(fd) {
                    Some(FdEntry::Socket(s)) => match s.kind {
                        SockKind::Tcp => SOCK_STREAM,
                        SockKind::Udp => SOCK_DGRAM,
                    },
                    Some(_) => return Response::ReturnErrno(errno::ENOTSOCK),
                    None => return Response::ReturnErrno(errno::EBADF),
                }
            }
            other => {
                trace!("getsockopt(fd={fd}, opt={other}) -> ENOPROTOOPT");
                return Response::ReturnErrno(errno::ENOPROTOOPT);
            }
        };
        let cap = match child_mem::read(self.child_pid, optlen, 4) {
            Ok(b) => u32::from_le_bytes(b[0..4].try_into().unwrap()) as usize,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        let n = cap.min(4);
        if let Err(e) = child_mem::write(self.child_pid, optval, &value.to_le_bytes()[..n]) {
            return Response::ReturnErrno(errno_of(&e));
        }
        let _ = child_mem::write(self.child_pid, optlen, &4u32.to_le_bytes());
        Response::ReturnValue(0)
    }

    /// `poll(fds, nfds, timeout_ms)` — `man 2 poll`.
    pub(crate) fn sys_poll(&self, fds_ptr: u64, nfds: u64, timeout_ms: i32) -> Response {
        let deadline = if timeout_ms < 0 {
            None
        } else {
            Some(Instant::now() + Duration::from_millis(timeout_ms as u64))
        };
        self.poll_common(fds_ptr, nfds, deadline)
    }

    /// `ppoll(fds, nfds, timeout_ts, sigmask, sigsetsize)` — `man 2 ppoll`.
    /// The signal mask is ignored (documented: signal delivery is Stage 4).
    pub(crate) fn sys_ppoll(&self, fds_ptr: u64, nfds: u64, ts_ptr: u64, _sigmask: u64) -> Response {
        let deadline = if ts_ptr == 0 {
            None
        } else {
            match child_mem::read(self.child_pid, ts_ptr, 16) {
                Ok(b) => {
                    let sec = i64::from_le_bytes(b[0..8].try_into().unwrap());
                    let nsec = i64::from_le_bytes(b[8..16].try_into().unwrap());
                    if sec < 0 || nsec < 0 {
                        return Response::ReturnErrno(errno::EINVAL);
                    }
                    Some(Instant::now() + Duration::new(sec as u64, nsec as u32))
                }
                Err(e) => return Response::ReturnErrno(errno_of(&e)),
            }
        };
        self.poll_common(fds_ptr, nfds, deadline)
    }

    /// The shared poll implementation: snapshot readiness, and if nothing is
    /// ready, sleep on the union of interesting host fds (netstack packet fd
    /// + stdio) bounded by the deadline, then re-check.
    fn poll_common(&self, fds_ptr: u64, nfds: u64, deadline: Option<Instant>) -> Response {
        if nfds > 1024 {
            return Response::ReturnErrno(errno::EINVAL);
        }
        let bytes = match child_mem::read(self.child_pid, fds_ptr, nfds * 8) {
            Ok(b) => b,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        let mut fds = socket::parse_pollfds(&bytes);

        loop {
            // --- readiness snapshot ---------------------------------------
            let mut host_waits: Vec<libc::pollfd> = Vec::new();
            {
                let fs = self.fs.lock().unwrap();
                let mut net = self.net.lock().unwrap();
                for f in &mut fds {
                    f.revents = 0;
                    if f.fd < 0 {
                        continue; // negative fds are ignored per POSIX
                    }
                    match fs.get(f.fd) {
                        Some(FdEntry::Stdio { host_fd }) => {
                            host_waits.push(libc::pollfd {
                                fd: *host_fd,
                                events: f.events as libc::c_short,
                                revents: 0,
                            });
                        }
                        Some(FdEntry::File { .. }) | Some(FdEntry::Dir { .. }) => {
                            // Regular files and directories are always ready
                            // (POSIX); only report what was asked for.
                            f.revents = f.events & (POLLIN | POLLOUT);
                        }
                        Some(FdEntry::Socket(s)) => {
                            let Some(ns) = net.as_mut() else {
                                f.revents = POLLNVAL;
                                continue;
                            };
                            let handle = s.handle;
                            match s.kind {
                                SockKind::Tcp => match s.state {
                                    SockState::Listening => {
                                        if ns.tcp_is_established(handle) && f.events & POLLIN != 0 {
                                            f.revents |= POLLIN;
                                        }
                                    }
                                    SockState::Connecting => {
                                        match ns.tcp_connect_status(handle) {
                                            Some(Ok(())) => {
                                                if f.events & POLLOUT != 0 {
                                                    f.revents |= POLLOUT;
                                                }
                                            }
                                            Some(Err(_)) => f.revents |= POLLERR,
                                            None => {}
                                        }
                                    }
                                    _ => {
                                        let (r, w) = ns.tcp_readiness(handle);
                                        if r && f.events & POLLIN != 0 {
                                            f.revents |= POLLIN;
                                        }
                                        if w && f.events & POLLOUT != 0 {
                                            f.revents |= POLLOUT;
                                        }
                                        if !r && !w {
                                            f.revents |= POLLHUP & (f.events | POLLHUP);
                                        }
                                    }
                                },
                                SockKind::Udp => {
                                    let (r, w) = ns.udp_readiness(handle);
                                    if r && f.events & POLLIN != 0 {
                                        f.revents |= POLLIN;
                                    }
                                    if w && f.events & POLLOUT != 0 {
                                        f.revents |= POLLOUT;
                                    }
                                }
                            }
                        }
                        Some(FdEntry::RealFd { .. }) | None => f.revents = POLLNVAL,
                    }
                }
                if let Some(ns) = net.as_mut() {
                    host_waits.push(libc::pollfd {
                        fd: ns.raw_fd(),
                        events: POLLIN as libc::c_short,
                        revents: 0,
                    });
                }
            }

            // Stdio readiness comes from the native poll below; first check
            // whether socket/file fds already produced events.
            let mut ready: usize = fds.iter().filter(|f| f.revents != 0).count();

            // --- wait ------------------------------------------------------
            if ready == 0 && !host_waits.is_empty() {
                let timeout = match deadline {
                    Some(d) => {
                        let t = Instant::now();
                        if t >= d {
                            0
                        } else {
                            // 100ms cap: netstack timers need servicing.
                            d.duration_since(t).min(Duration::from_millis(100)).as_millis() as i32
                        }
                    }
                    None => 100,
                };
                // SAFETY: host_waits is a valid pollfd array for the call.
                let n = unsafe {
                    libc::poll(host_waits.as_mut_ptr(), host_waits.len() as libc::nfds_t, timeout)
                };
                if n > 0 {
                    // Fold stdio readiness back into the result set.
                    let fs = self.fs.lock().unwrap();
                    for f in &mut fds {
                        if let Some(FdEntry::Stdio { host_fd }) = fs.get(f.fd)
                            && let Some(hw) = host_waits.iter().find(|h| h.fd == *host_fd)
                        {
                            f.revents = hw.revents & (f.events | POLLERR | POLLHUP | POLLNVAL);
                        }
                    }
                }
                ready = fds.iter().filter(|f| f.revents != 0).count();
            }

            if ready > 0 || deadline.is_some_and(|d| Instant::now() >= d) || timeout_zero(&deadline)
            {
                let out = socket::serialize_pollfds(&fds);
                return match child_mem::write(self.child_pid, fds_ptr, &out) {
                    Ok(()) => Response::ReturnValue(ready as i64),
                    Err(e) => Response::ReturnErrno(errno_of(&e)),
                };
            }
        }
    }

    /// Read and parse a `sockaddr_in` from the child.
    fn read_sockaddr(&self, addr: u64, len: u64) -> Result<SockAddrIn, i32> {
        if !(16..=128).contains(&len) {
            return Err(errno::EINVAL);
        }
        let bytes = child_mem::read(self.child_pid, addr, len).map_err(|e| errno_of(&e))?;
        match socket::parse_sockaddr_in(&bytes) {
            Ok(sa) => Ok(sa),
            Err(socket::SockAddrError::TooShort) => Err(errno::EINVAL),
            Err(socket::SockAddrError::UnsupportedFamily(fam)) => {
                trace!("sockaddr family {fam} -> EAFNOSUPPORT");
                Err(errno::EAFNOSUPPORT)
            }
        }
    }

    /// Tear down a socket fd's netstack state (close path).
    pub(crate) fn sock_destroy(&self, entry: SocketEntry) {
        let mut net = self.net.lock().unwrap();
        if let Some(ns) = net.as_mut() {
            match entry.kind {
                SockKind::Tcp => {
                    // Orderly FIN if we ever connected; the follow-up poll in
                    // tcp_close transmits it before we drop the socket.
                    if matches!(
                        entry.state,
                        SockState::Connected | SockState::Listening | SockState::Connecting
                    ) {
                        ns.tcp_close(entry.handle);
                    }
                    ns.remove(entry.handle);
                }
                SockKind::Udp => ns.remove(entry.handle),
            }
        }
    }
}

/// Is this fd's socket non-blocking? (Small helper to avoid holding the fs
/// lock across netstack calls.)
fn entry_nonblocking(kernel: &Kernel, fd: i32) -> bool {
    let fs = kernel.fs.lock().unwrap();
    matches!(fs.get(fd), Some(FdEntry::Socket(s)) if s.nonblocking)
}

/// True when the caller passed timeout 0 (poll must not sleep).
fn timeout_zero(deadline: &Option<Instant>) -> bool {
    deadline.is_some_and(|d| d <= Instant::now())
}

/// errno passthrough helper (same rule as handlers.rs).
fn errno_of(e: &std::io::Error) -> i32 {
    e.raw_os_error().unwrap_or(errno::EINVAL)
}
