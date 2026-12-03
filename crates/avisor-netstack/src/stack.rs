//! The `NetStack`: smoltcp's interface + sockets, and the drive loop that
//! makes blocking socket operations work.
//!
//! smoltcp is a *poll-driven* stack: nothing happens unless `iface.poll()` is
//! called, and `iface.poll_delay()` tells you the earliest moment a timer
//! (retransmission, delayed ACK, ARP expiry) next needs attention. Our
//! blocking operations therefore all share one pattern:
//!
//! ```text
//! loop {
//!     iface.poll(...)              // ingest frames, advance state machines
//!     check the socket             // done? error?
//!     wait_io(deadline)            // sleep on the packet fd, bounded by
//! }                                // poll_delay and the deadline
//! ```
//!
//! Stage 3 drives the stack lazily from inside socket syscalls (the sandbox
//! is single-threaded, so only one operation is outstanding). Stage 4's
//! servers need packets processed *between* syscalls, which is when a
//! reactor thread arrives — noted in the stage document.
//!
//! Ephemeral ports: smoltcp's `connect` rejects local port 0, so the stack
//! allocates ports itself from the IANA ephemeral range (49152+).

use std::io;
use std::os::unix::io::RawFd;
use std::time::{Duration, Instant as StdInstant};

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::{icmp, tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, Ipv4Address};

use crate::device::{Backend, HostDevice};

/// How the sandbox reaches the network.
#[derive(Debug, Clone)]
pub struct NetConfig {
    /// Which kernel mechanism bridges us (`AF_PACKET` vs persistent tap).
    pub backend: Backend,
    /// Host interface to bridge (e.g. `mv1`, `eth0`, or the tap name).
    pub iface: String,
    /// The sandbox's IPv4 address (must not be assigned to any kernel
    /// interface — the kernel silently dropping "foreign" packets is what
    /// keeps it from interfering).
    pub ip: std::net::Ipv4Addr,
    /// Prefix length for the sandbox address (e.g. 30 for a /30 veth pair).
    pub prefix: u8,
    /// Optional default gateway (for off-link destinations).
    pub gateway: Option<std::net::Ipv4Addr>,
}

/// An IP endpoint in std types (address, port).
pub type Endpoint = (std::net::IpAddr, u16);

/// The result of a blocking TCP receive.
pub enum TcpRecv {
    /// Received bytes.
    Data(Vec<u8>),
    /// The peer closed the connection (orderly EOF).
    Eof,
}

/// smoltcp + bridge + socket set. One per sandbox.
pub struct NetStack {
    device: HostDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    /// IPv4 address configured for this sandbox interface.
    ///
    /// smoltcp keeps this address inside [`Interface`], but socket-facing
    /// Linux APIs such as `getsockname(2)` also need it when a connected UDP
    /// socket asks which source address routing selected.
    local_ipv4: std::net::Ipv4Addr,
    /// Next ephemeral port candidate (49152..=65535, wrapping).
    next_ephemeral: u16,
}

/// Convenience: smoltcp's clock.
fn now() -> Instant {
    Instant::now()
}

impl NetStack {
    /// Bring up the stack on `config.iface` with the sandbox address.
    ///
    /// # Errors
    /// `EPERM` without `CAP_NET_RAW`, `ENODEV` for a missing interface.
    pub fn new(config: &NetConfig) -> io::Result<Self> {
        let mut device = HostDevice::open(config.backend, &config.iface)?;
        let mac = EthernetAddress(device.mac());
        // Interface::new borrows the device only for the call (to read its
        // capabilities); ownership stays with us.
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ethernet(mac)),
            &mut device,
            now(),
        );
        let ip = IpCidr::new(IpAddress::from(config.ip), config.prefix);
        iface.update_ip_addrs(|addrs| {
            addrs.push(ip).expect("one address always fits");
        });
        if let Some(gw) = config.gateway {
            iface
                .routes_mut()
                .add_default_ipv4_route(Ipv4Address::from(gw))
                .map_err(|_| io::Error::other("failed to install default route"))?;
        }
        Ok(Self {
            device,
            iface,
            sockets: SocketSet::new(vec![]),
            local_ipv4: config.ip,
            next_ephemeral: 49152,
        })
    }

    /// The packet fd, for poll()-based waiting.
    pub fn raw_fd(&self) -> RawFd {
        self.device.raw_fd()
    }

    /// One non-blocking pass of the state machines.
    pub fn poll_once(&mut self) {
        self.iface.poll(now(), &mut self.device, &mut self.sockets);
    }

    /// Allocate an ephemeral local port. Toy policy: a wrapping counter with
    /// no in-use check (collisions surface as connect errors; documented).
    fn ephemeral_port(&mut self) -> u16 {
        let p = self.next_ephemeral;
        self.next_ephemeral = if p == u16::MAX { 49152 } else { p + 1 };
        p
    }

    /// Sleep until a frame arrives, a smoltcp timer fires, or the deadline
    /// passes (`ETIMEDOUT`). Called between drive-loop iterations.
    fn wait_io(&mut self, deadline: Option<StdInstant>) -> Result<(), i32> {
        // poll_delay returns smoltcp's own Duration; convert to std's.
        let mut timeout = self
            .iface
            .poll_delay(now(), &self.sockets)
            .map(|d| Duration::from_millis(d.total_millis()))
            .unwrap_or(Duration::from_secs(1))
            .min(Duration::from_secs(1));
        if let Some(d) = deadline {
            let t = StdInstant::now();
            if t >= d {
                return Err(libc::ETIMEDOUT);
            }
            timeout = timeout.min(d - t);
        }
        let mut pfd = libc::pollfd {
            fd: self.device.raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd; a timeout of 0 is fine (busy recheck).
        let ret = unsafe { libc::poll(&mut pfd, 1, timeout.as_millis() as i32) };
        if ret < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                return Ok(()); // treat EINTR as a wakeup
            }
            return Err(e.raw_os_error().unwrap_or(libc::EIO));
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // TCP
    // -----------------------------------------------------------------------

    /// Create a TCP socket with 64 KiB rx/tx buffers; returns its handle.
    pub fn tcp_open(&mut self) -> SocketHandle {
        let socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 65536]),
            tcp::SocketBuffer::new(vec![0u8; 65536]),
        );
        self.sockets.add(socket)
    }

    /// `listen(port)`: passively open on a local port.
    pub fn tcp_listen(&mut self, h: SocketHandle, port: u16) -> Result<(), i32> {
        self.sockets
            .get_mut::<tcp::Socket>(h)
            .listen(port)
            .map_err(|_| libc::EADDRINUSE)?;
        self.poll_once();
        Ok(())
    }

    /// Start a non-blocking connect: issues the smoltcp connect and returns
    /// immediately; completion is observed via [`tcp_connect_status`].
    pub fn tcp_connect_start(
        &mut self,
        h: SocketHandle,
        ip: std::net::Ipv4Addr,
        port: u16,
    ) -> Result<(), i32> {
        let local_port = self.ephemeral_port();
        self.sockets
            .get_mut::<tcp::Socket>(h)
            .connect(
                self.iface.context(),
                (IpAddress::from(ip), port),
                local_port,
            )
            .map_err(|e| match e {
                tcp::ConnectError::InvalidState => libc::EISCONN,
                tcp::ConnectError::Unaddressable => libc::EADDRNOTAVAIL,
            })?;
        self.poll_once();
        Ok(())
    }

    /// Non-blocking connect progress: `Some(Ok(()))` established,
    /// `Some(Err(errno))` failed, `None` still in progress.
    pub fn tcp_connect_status(&mut self, h: SocketHandle) -> Option<Result<(), i32>> {
        self.poll_once();
        match self.sockets.get_mut::<tcp::Socket>(h).state() {
            tcp::State::Established => Some(Ok(())),
            tcp::State::Closed => Some(Err(libc::ECONNREFUSED)),
            _ => None,
        }
    }

    /// Blocking wait for a listener to receive a connection (accept path).
    pub fn tcp_accept_wait(
        &mut self,
        h: SocketHandle,
        deadline: Option<StdInstant>,
    ) -> Result<(), i32> {
        loop {
            self.poll_once();
            if self.sockets.get_mut::<tcp::Socket>(h).state() == tcp::State::Established {
                return Ok(());
            }
            self.wait_io(deadline)?;
        }
    }

    /// Blocking `connect` with a deadline. Drives the stack through the
    /// three-way handshake.
    pub fn tcp_connect(
        &mut self,
        h: SocketHandle,
        ip: std::net::Ipv4Addr,
        port: u16,
        deadline: Option<StdInstant>,
    ) -> Result<(), i32> {
        let local_port = self.ephemeral_port();
        self.sockets
            .get_mut::<tcp::Socket>(h)
            .connect(
                self.iface.context(),
                (IpAddress::from(ip), port),
                local_port,
            )
            .map_err(|e| match e {
                tcp::ConnectError::InvalidState => libc::EISCONN,
                tcp::ConnectError::Unaddressable => libc::EADDRNOTAVAIL,
            })?;
        loop {
            self.poll_once();
            match self.sockets.get_mut::<tcp::Socket>(h).state() {
                tcp::State::Established => return Ok(()),
                // From SynSent, Closed means the peer sent RST (or the stack
                // gave up): ECONNREFUSED is the honest mapping.
                tcp::State::Closed => return Err(libc::ECONNREFUSED),
                _ => self.wait_io(deadline)?,
            }
        }
    }

    /// Blocking send of at least one byte; returns how many were queued.
    pub fn tcp_send(
        &mut self,
        h: SocketHandle,
        data: &[u8],
        deadline: Option<StdInstant>,
    ) -> Result<usize, i32> {
        loop {
            if let Some(sent) = self.tcp_send_once(h, data)? {
                return Ok(sent);
            }
            self.wait_io(deadline)?;
        }
    }

    /// Attempt one nonblocking TCP send-buffer enqueue.
    ///
    /// Any positive partial write completes `send(2)` immediately. `None`
    /// means the connection remains valid but its send buffer currently has
    /// no room, allowing the Sentry reactor to park the guest without a
    /// blocking OS thread.
    pub fn tcp_send_once(&mut self, h: SocketHandle, data: &[u8]) -> Result<Option<usize>, i32> {
        if data.is_empty() {
            return Ok(Some(0));
        }
        self.poll_once();
        let socket = self.sockets.get_mut::<tcp::Socket>(h);
        match socket.send_slice(data) {
            Ok(n) if n > 0 => {
                self.poll_once();
                Ok(Some(n))
            }
            Ok(_) => Ok(None),
            Err(tcp::SendError::InvalidState) => Err(libc::EPIPE),
        }
    }

    /// Blocking receive of up to `max` bytes; `TcpRecv::Eof` on orderly close.
    pub fn tcp_recv(
        &mut self,
        h: SocketHandle,
        max: usize,
        deadline: Option<StdInstant>,
    ) -> Result<TcpRecv, i32> {
        loop {
            if let Some(received) = self.tcp_recv_once(h, max)? {
                return Ok(received);
            }
            self.wait_io(deadline)?;
        }
    }

    /// Attempt one nonblocking TCP receive snapshot.
    ///
    /// Returns `Ok(None)` while a live connection has no queued bytes,
    /// `Data` when bytes were consumed, and `Eof` after the peer's FIN. This
    /// mirrors gVisor's readiness-then-read split and lets the Sentry reactor
    /// park the guest without retaining a blocking OS thread.
    pub fn tcp_recv_once(&mut self, h: SocketHandle, max: usize) -> Result<Option<TcpRecv>, i32> {
        self.poll_once();
        let socket = self.sockets.get_mut::<tcp::Socket>(h);
        if socket.can_recv() {
            let mut buf = vec![0u8; max.min(65536)];
            return match socket.recv_slice(&mut buf) {
                Ok(n) => {
                    buf.truncate(n);
                    Ok(Some(TcpRecv::Data(buf)))
                }
                Err(_) => Err(libc::EIO),
            };
        }
        // No data and none will ever come: the peer's FIN was consumed.
        if !socket.may_recv() {
            return Ok(Some(TcpRecv::Eof));
        }
        Ok(None)
    }

    /// Bytes pending in a TCP socket's receive buffer (FIONREAD).
    pub fn tcp_recv_queue(&mut self, h: SocketHandle) -> usize {
        self.poll_once();
        self.sockets.get_mut::<tcp::Socket>(h).recv_queue()
    }

    /// Orderly close (FIN).
    pub fn tcp_close(&mut self, h: SocketHandle) {
        self.sockets.get_mut::<tcp::Socket>(h).close();
        self.poll_once();
    }

    /// Abortive close (RST) — used when the fd is dropped mid-connection.
    pub fn tcp_abort(&mut self, h: SocketHandle) {
        self.sockets.get_mut::<tcp::Socket>(h).abort();
        self.poll_once();
    }

    /// Remove the socket from the set (after close/abort).
    pub fn remove(&mut self, h: SocketHandle) {
        self.sockets.remove(h);
    }

    /// Readiness snapshot for poll(2): (readable, writable).
    ///
    /// `readable` is true when data is available OR the connection ended
    /// (so the reader can observe EOF) OR — for listeners — a connection is
    /// waiting to be accepted (the caller distinguishes via its own state).
    pub fn tcp_readiness(&mut self, h: SocketHandle) -> (bool, bool) {
        self.poll_once();
        let socket = self.sockets.get_mut::<tcp::Socket>(h);
        let readable = socket.can_recv() || !socket.may_recv();
        let writable = socket.can_send();
        (readable, writable)
    }

    /// Whether a (listening or connecting) socket reached Established.
    pub fn tcp_is_established(&mut self, h: SocketHandle) -> bool {
        self.poll_once();
        self.sockets.get_mut::<tcp::Socket>(h).state() == tcp::State::Established
    }

    /// (local, remote) endpoints in std types, for getsockname/getpeername.
    pub fn tcp_endpoints(&mut self, h: SocketHandle) -> (Option<Endpoint>, Option<Endpoint>) {
        let socket = self.sockets.get_mut::<tcp::Socket>(h);
        let conv = |e: smoltcp::wire::IpEndpoint| {
            let ip = match e.addr {
                IpAddress::Ipv4(v4) => std::net::IpAddr::V4(std::net::Ipv4Addr::from(v4)),
                #[allow(unreachable_patterns)]
                _ => std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            };
            (ip, e.port)
        };
        (
            socket.local_endpoint().map(conv),
            socket.remote_endpoint().map(conv),
        )
    }

    // -----------------------------------------------------------------------
    // UDP
    // -----------------------------------------------------------------------

    /// Create a UDP socket with room for 64 datagrams / 64 KiB each way.
    pub fn udp_open(&mut self) -> SocketHandle {
        let socket = udp::Socket::new(
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0u8; 65536]),
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0u8; 65536]),
        );
        self.sockets.add(socket)
    }

    /// `bind(port)`; port 0 picks an ephemeral port.
    pub fn udp_bind(&mut self, h: SocketHandle, port: u16) -> Result<u16, i32> {
        let port = if port == 0 { self.ephemeral_port() } else { port };
        self.sockets
            .get_mut::<udp::Socket>(h)
            .bind(port)
            .map_err(|_| libc::EADDRINUSE)?;
        Ok(port)
    }

    /// The socket's local port, if bound.
    pub fn udp_local_port(&mut self, h: SocketHandle) -> Option<u16> {
        let socket = self.sockets.get_mut::<udp::Socket>(h);
        let ep = socket.endpoint();
        (ep.port != 0).then_some(ep.port)
    }

    /// The IPv4 source address configured for outbound packets.
    ///
    /// A connected UDP socket reports this address from `getsockname(2)`;
    /// unconnected wildcard-bound sockets continue to report `0.0.0.0`.
    pub fn local_ipv4(&self) -> std::net::Ipv4Addr {
        self.local_ipv4
    }

    /// `sendto`: one datagram to (ip, port). Auto-binds an ephemeral port if
    /// the socket was never bound (UDP semantics).
    pub fn udp_send_to(
        &mut self,
        h: SocketHandle,
        data: &[u8],
        ip: std::net::Ipv4Addr,
        port: u16,
    ) -> Result<usize, i32> {
        loop {
            if let Some(sent) = self.udp_send_to_once(h, data, ip, port)? {
                return Ok(sent);
            }
            self.wait_io(None)?;
        }
    }

    /// Attempt one nonblocking atomic UDP datagram enqueue.
    ///
    /// The first send auto-binds an ephemeral local port. `None` reports a
    /// full datagram queue without consuming any payload, preserving UDP's
    /// all-or-nothing send semantics across reactor retries.
    pub fn udp_send_to_once(
        &mut self,
        h: SocketHandle,
        data: &[u8],
        ip: std::net::Ipv4Addr,
        port: u16,
    ) -> Result<Option<usize>, i32> {
        if self.udp_local_port(h).is_none() {
            self.udp_bind(h, 0)?;
        }
        self.poll_once();
        let socket = self.sockets.get_mut::<udp::Socket>(h);
        let meta = smoltcp::wire::IpEndpoint::from((IpAddress::from(ip), port));
        match socket.send(data.len(), meta) {
            Ok(buf) => {
                buf.copy_from_slice(data);
                self.poll_once();
                Ok(Some(data.len()))
            }
            Err(udp::SendError::BufferFull) => Ok(None),
            Err(_) => Err(libc::EADDRNOTAVAIL),
        }
    }

    /// Blocking `recvfrom`: one datagram and its source.
    pub fn udp_recv_from(
        &mut self,
        h: SocketHandle,
        max: usize,
        deadline: Option<StdInstant>,
    ) -> Result<(Vec<u8>, std::net::Ipv4Addr, u16), i32> {
        loop {
            if let Some(received) = self.udp_recv_from_once(h, max)? {
                return Ok(received);
            }
            self.wait_io(deadline)?;
        }
    }

    /// Attempt one nonblocking UDP receive snapshot.
    ///
    /// One queued datagram is consumed and truncated to `max`, matching
    /// `recvfrom(2)`. `Ok(None)` means the receive queue is currently empty.
    pub fn udp_recv_from_once(
        &mut self,
        h: SocketHandle,
        max: usize,
    ) -> Result<Option<(Vec<u8>, std::net::Ipv4Addr, u16)>, i32> {
        self.poll_once();
        let socket = self.sockets.get_mut::<udp::Socket>(h);
        match socket.recv() {
            Ok((data, meta)) => {
                let n = data.len().min(max);
                let out = data[..n].to_vec();
                let src = match meta.endpoint.addr {
                    // smoltcp's wire types convert to core::net's.
                    IpAddress::Ipv4(v4) => std::net::Ipv4Addr::from(v4),
                    #[allow(unreachable_patterns)]
                    _ => std::net::Ipv4Addr::UNSPECIFIED,
                };
                Ok(Some((out, src, meta.endpoint.port)))
            }
            Err(udp::RecvError::Exhausted) => Ok(None),
            // Truncated cannot occur (we always take the whole datagram),
            // but refuse loudly rather than hide a netstack inconsistency.
            Err(udp::RecvError::Truncated) => Err(libc::EIO),
        }
    }

    /// UDP readiness for poll(2): readable when a datagram is queued;
    /// writable whenever the tx buffer has room (always, at our sizes).
    pub fn udp_readiness(&mut self, h: SocketHandle) -> (bool, bool) {
        self.poll_once();
        let socket = self.sockets.get_mut::<udp::Socket>(h);
        (socket.can_recv(), socket.can_send())
    }

    // -----------------------------------------------------------------------
    // ICMP
    // -----------------------------------------------------------------------

    /// Create an IPv4 ICMP socket for Linux ping-socket semantics.
    ///
    /// The socket remains unbound until the first Echo Request reveals the
    /// identifier that must demultiplex its Echo Replies.
    pub fn icmp_open(&mut self) -> SocketHandle {
        let socket = icmp::Socket::new(
            icmp::PacketBuffer::new(
                vec![icmp::PacketMetadata::EMPTY; 64],
                vec![0u8; 64 * 1024],
            ),
            icmp::PacketBuffer::new(
                vec![icmp::PacketMetadata::EMPTY; 64],
                vec![0u8; 64 * 1024],
            ),
        );
        self.sockets.add(socket)
    }

    /// Bind an ICMP socket to one Echo identifier if not already bound.
    pub fn icmp_bind_ident(&mut self, h: SocketHandle, ident: u16) -> Result<(), i32> {
        let socket = self.sockets.get_mut::<icmp::Socket>(h);
        if socket.is_open() {
            return Ok(());
        }
        socket
            .bind(icmp::Endpoint::Ident(ident))
            .map_err(|_| libc::EINVAL)
    }

    /// Attempt one atomic ICMP packet enqueue.
    pub fn icmp_send_to_once(
        &mut self,
        h: SocketHandle,
        data: &[u8],
        ip: std::net::Ipv4Addr,
    ) -> Result<Option<usize>, i32> {
        if data.len() < 8 {
            return Err(libc::EINVAL);
        }
        // Linux ping sockets accept Echo messages. Binding to the packet's
        // identifier lets smoltcp route only matching replies to this socket.
        let ident = u16::from_be_bytes([data[4], data[5]]);
        self.icmp_bind_ident(h, ident)?;
        self.poll_once();
        let socket = self.sockets.get_mut::<icmp::Socket>(h);
        match socket.send_slice(data, IpAddress::from(ip)) {
            Ok(()) => {
                self.poll_once();
                Ok(Some(data.len()))
            }
            Err(icmp::SendError::BufferFull) => Ok(None),
            Err(icmp::SendError::Unaddressable) => Err(libc::EDESTADDRREQ),
        }
    }

    /// Receive one complete ICMP packet and its IPv4 source address.
    pub fn icmp_recv_from_once(
        &mut self,
        h: SocketHandle,
        max: usize,
    ) -> Result<Option<(Vec<u8>, std::net::Ipv4Addr)>, i32> {
        self.poll_once();
        let socket = self.sockets.get_mut::<icmp::Socket>(h);
        match socket.recv() {
            Ok((data, endpoint)) => {
                let length = data.len().min(max);
                let source = match endpoint {
                    IpAddress::Ipv4(address) => std::net::Ipv4Addr::from(address),
                    #[allow(unreachable_patterns)]
                    _ => std::net::Ipv4Addr::UNSPECIFIED,
                };
                Ok(Some((data[..length].to_vec(), source)))
            }
            Err(icmp::RecvError::Exhausted) => Ok(None),
            Err(icmp::RecvError::Truncated) => Err(libc::EIO),
        }
    }

    /// ICMP readiness for `poll(2)` and the pending-syscall reactor.
    pub fn icmp_readiness(&mut self, h: SocketHandle) -> (bool, bool) {
        self.poll_once();
        let socket = self.sockets.get_mut::<icmp::Socket>(h);
        (socket.can_recv(), socket.can_send())
    }
}
