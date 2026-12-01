//! The `AF_PACKET` host bridge: a `smoltcp::phy::Device` over a raw packet
//! socket.
//!
//! `AF_PACKET` (`man 7 packet`) is the kernel's raw-frame interface: with
//! `SOCK_RAW` we send and receive complete Ethernet frames on a named
//! interface. It requires `CAP_NET_RAW` (root or the capability) — the one
//! privilege the Sentry needs for networking.
//!
//! Design notes:
//!
//! - **Our MAC is the interface's own MAC** (read from sysfs). Frames to it
//!   are delivered to our socket without promiscuous mode, and the host
//!   kernel ignores the sandbox's IP traffic because that IP is not assigned
//!   to any kernel interface — it drops the packets silently, which is why
//!   this design needs no iptables rules to suppress RSTs (unlike running
//!   the stack on the host's own IP).
//! - **Outgoing frames are filtered out on receive.** A packet socket sees
//!   its own transmissions (`sll_pkttype == PACKET_OUTGOING`); feeding them
//!   back to smoltcp would corrupt every protocol state machine.
//! - **The fd is non-blocking.** smoltcp's `Device::receive` is polled, so
//!   "no frame" must be an immediate `None`, not a sleep.

use std::io;
use std::os::unix::io::RawFd;

use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::time::Instant;

/// `ETH_P_ALL` (`linux/if_ether.h`): receive every ethertype; smoltcp drops
/// what it does not speak. In network byte order for the socket call.
const ETH_P_ALL: u16 = 0x0003;

/// `PACKET_OUTGOING` (`linux/if_packet.h`): `sll_pkttype` for frames sent by
/// this host — our own transmissions echoed back to us.
const PACKET_OUTGOING: u8 = 4;

/// Broadcast MAC: ARP requests and friends are addressed here.
const BROADCAST: [u8; 6] = [0xff; 6];

/// An `AF_PACKET` socket bound to one interface, usable as a smoltcp device.
pub struct AfPacketDevice {
    fd: RawFd,
    mac: [u8; 6],
    mtu: usize,
}

impl AfPacketDevice {
    /// Open and bind a raw packet socket on `iface`, reading its MAC and MTU
    /// from sysfs.
    ///
    /// # Errors
    /// `EPERM` without `CAP_NET_RAW`; `ENODEV` for unknown interfaces.
    pub fn open(iface: &str) -> io::Result<Self> {
        // SAFETY: sysfs reads; iface names cannot contain '/' from our CLI
        // parsing, but even a hostile name just yields ENOENT here.
        let mac = read_mac(iface)?;
        let mtu = std::fs::read_to_string(format!("/sys/class/net/{iface}/mtu"))
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(1500);

        // SAFETY: socket(2) with constant arguments.
        let fd = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                ETH_P_ALL.to_be() as i32,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        // SAFETY: if_nametoindex on a valid C string.
        let ifindex = {
            let c = std::ffi::CString::new(iface).map_err(|_| io::Error::other("bad iface name"))?;
            let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
            if idx == 0 {
                let e = io::Error::last_os_error();
                unsafe {
                    libc::close(fd);
                }
                return Err(e);
            }
            idx
        };

        // Bind to the interface so send() needs no per-frame addressing.
        // SAFETY: standard sockaddr_ll initialization.
        let addr = libc::sockaddr_ll {
            sll_family: libc::AF_PACKET as libc::c_ushort,
            sll_protocol: ETH_P_ALL.to_be(),
            sll_ifindex: ifindex as i32,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 0,
            sll_addr: [0; 8],
        };
        // SAFETY: `addr` is a valid sockaddr_ll of the stated size.
        let ret = unsafe {
            libc::bind(
                fd,
                &addr as *const libc::sockaddr_ll as *const libc::sockaddr,
                size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            let e = io::Error::last_os_error();
            unsafe {
                libc::close(fd);
            }
            return Err(e);
        }

        Ok(Self { fd, mac, mtu })
    }

    /// Our interface's MAC — also the sandbox stack's MAC.
    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// The raw fd, for poll()ing in the drive loop.
    pub fn raw_fd(&self) -> RawFd {
        self.fd
    }
}

impl Drop for AfPacketDevice {
    fn drop(&mut self) {
        // SAFETY: we own the fd.
        unsafe {
            let _ = libc::close(self.fd);
        }
    }
}

/// Read an interface's MAC from sysfs (`/sys/class/net/<iface>/address`).
fn read_mac(iface: &str) -> io::Result<[u8; 6]> {
    let s = std::fs::read_to_string(format!("/sys/class/net/{iface}/address"))?;
    let mut mac = [0u8; 6];
    let mut i = 0;
    for part in s.trim().split(':') {
        if i >= 6 {
            return Err(io::Error::other("malformed MAC in sysfs"));
        }
        mac[i] = u8::from_str_radix(part, 16).map_err(|_| io::Error::other("malformed MAC"))?;
        i += 1;
    }
    if i != 6 {
        return Err(io::Error::other("malformed MAC in sysfs"));
    }
    Ok(mac)
}

/// One received frame, owned.
pub struct RxToken {
    frame: Vec<u8>,
}

/// A transmit slot: frames are built in a fresh buffer and sent on consume.
pub struct TxToken {
    fd: RawFd,
}

impl phy::RxToken for RxToken {
    /// Hand the frame to smoltcp's parser.
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        f(&mut self.frame)
    }
}

impl phy::TxToken for TxToken {
    /// Build the frame in a scratch buffer, then transmit it verbatim —
    /// `SOCK_RAW` sends complete Ethernet frames.
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        // SAFETY: `buf` is valid for its length; a short or failed send only
        // drops this frame, which TCP treats as ordinary loss.
        let n = unsafe { libc::send(self.fd, buf.as_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
        if n < 0 {
            // Log-worthy but not fatal; smoltcp will retransmit.
            eprintln!("[netstack] frame tx failed: {}", io::Error::last_os_error());
        }
        result
    }
}

impl Device for AfPacketDevice {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken;

    /// Dequeue one frame addressed to us, or `None` if the socket is empty.
    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let mut buf = vec![0u8; self.mtu + 64];
        loop {
            let mut from: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
            let mut from_len = size_of::<libc::sockaddr_ll>() as libc::socklen_t;
            // SAFETY: `buf` and `from` are valid for the call.
            let n = unsafe {
                libc::recvfrom(
                    self.fd,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    0,
                    &mut from as *mut libc::sockaddr_ll as *mut libc::sockaddr,
                    &mut from_len,
                )
            };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::WouldBlock {
                    return None; // queue empty
                }
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return None; // transient errors drop the frame
            }
            // Skip our own transmissions echoed back by the tap.
            if from.sll_pkttype == PACKET_OUTGOING {
                continue;
            }
            let frame = &buf[..n as usize];
            if frame.len() < 14 {
                continue; // runt: shorter than an Ethernet header
            }
            // Accept only frames for our MAC or broadcast; the kernel hands
            // us everything on a shared medium otherwise.
            let dst: [u8; 6] = frame[0..6].try_into().unwrap();
            if dst != self.mac && dst != BROADCAST {
                continue;
            }
            return Some((
                RxToken {
                    frame: frame.to_vec(),
                },
                TxToken { fd: self.fd },
            ));
        }
    }

    /// We can always try to transmit (the kernel drops on a full queue).
    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(TxToken { fd: self.fd })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = self.mtu;
        // Do not verify receive checksums. Frames from a veth peer (and from
        // most NICs) carry CHECKSUM_PARTIAL: the sender's kernel leaves the
        // transport checksum unfilled because it expects the *receiving*
        // hardware to complete it — and we are the receiving "hardware".
        // Dropping those frames as corrupt stalls every connection (found
        // the hard way: SYN-ACKs arrived and smoltcp silently discarded
        // them). `Tx` = compute on send, skip verification on receive.
        let mut csum = smoltcp::phy::ChecksumCapabilities::default();
        csum.ipv4 = smoltcp::phy::Checksum::Tx;
        csum.tcp = smoltcp::phy::Checksum::Tx;
        csum.udp = smoltcp::phy::Checksum::Tx;
        csum.icmpv4 = smoltcp::phy::Checksum::Tx;
        caps.checksum = csum;
        caps
    }
}
