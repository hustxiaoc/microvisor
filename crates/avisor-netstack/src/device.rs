//! The host bridge: a `smoltcp::phy::Device` over either of two kernel
//! interfaces, chosen by [`Backend`].
//!
//! - **`AF_PACKET`** (`man 7 packet`): raw Ethernet frames on an *existing*
//!   interface. Needs `CAP_NET_RAW` (root or the file capability). Good for
//!   bridging onto real NICs and veth pairs.
//! - **TUN/TAP** (`man 4 tun`): a virtual interface whose "wire" is a file
//!   descriptor. Root creates a *persistent* tap once
//!   (`ip tuntap add dev mv0 mode tap user $USER`); after that, opening it
//!   needs **no privileges at all** — the fully sudo-less path.
//!
//! Design notes:
//!
//! - **MACs.** For `AF_PACKET` our MAC is the interface's own (frames to it
//!   arrive without promiscuous mode). For a tap, the kernel side *is* the
//!   host endpoint and owns the interface's MAC, so the sandbox derives a
//!   distinct locally-administered one.
//! - **Checksums are not verified on receive.** veth, taps, and most NICs
//!   use TX checksum offload (`CHECKSUM_PARTIAL`): the sender leaves the
//!   transport checksum unfilled because it expects the *receiving hardware*
//!   to complete it — and we are the receiving "hardware". Verifying those
//!   frames stalls every connection (found the hard way in Stage 3).
//! - **The fd is non-blocking** so smoltcp's polled `receive` never sleeps.
//! - **AF_PACKET echoes** our own transmissions back (`PACKET_OUTGOING`);
//!   they are filtered. A tap never echoes, so no filter is needed there.

use std::io;
use std::os::unix::io::RawFd;

use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::time::Instant;

/// `ETH_P_ALL` (`linux/if_ether.h`): receive every ethertype; smoltcp drops
/// what it does not speak. Network byte order for the socket calls.
const ETH_P_ALL: u16 = 0x0003;

/// `PACKET_OUTGOING` (`linux/if_packet.h`): `sll_pkttype` for frames sent by
/// this host — our own transmissions echoed back to us.
const PACKET_OUTGOING: u8 = 4;

/// Broadcast MAC: ARP requests and friends are addressed here.
const BROADCAST: [u8; 6] = [0xff; 6];

/// `TUNSETIFF` (`linux/if_tun.h`): attach to a tap interface.
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
/// `IFF_TAP`: Ethernet framing (as opposed to `IFF_TUN`, raw IP).
const IFF_TAP: i16 = 0x0002;
/// `IFF_NO_PI`: no extra packet-information header on reads/writes.
const IFF_NO_PI: i16 = 0x1000;

/// Which kernel mechanism bridges us to the host network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// Raw packet socket on an existing interface (needs `CAP_NET_RAW`).
    Packet,
    /// Persistent TUN/TAP device owned by the current user (sudo-less).
    Tap,
}

/// A bridged host interface, usable as a smoltcp device.
pub struct HostDevice {
    fd: RawFd,
    backend: Backend,
    mac: [u8; 6],
    mtu: usize,
}

impl HostDevice {
    /// Open the bridge described by `backend` + `iface`:
    /// `Packet` binds an AF_PACKET socket to an existing interface;
    /// `Tap` attaches to a persistent tap device.
    ///
    /// # Errors
    /// `EPERM` without `CAP_NET_RAW` (Packet) or without ownership of the
    /// tap (Tap); `ENODEV` for unknown interfaces.
    pub fn open(backend: Backend, iface: &str) -> io::Result<Self> {
        let result = match backend {
            Backend::Packet => Self::open_packet(iface),
            Backend::Tap => Self::open_tap(iface),
        };
        result.map_err(|error| {
            let backend_name = match backend {
                Backend::Packet => "AF_PACKET",
                Backend::Tap => "TAP",
            };
            io::Error::new(
                error.kind(),
                format!("failed to attach {backend_name} interface {iface:?}: {error}"),
            )
        })
    }

    /// AF_PACKET on an existing interface, using the interface's own MAC.
    fn open_packet(iface: &str) -> io::Result<Self> {
        let mac = read_mac(iface)?;
        let mtu = read_mtu(iface);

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
            let c =
                std::ffi::CString::new(iface).map_err(|_| io::Error::other("bad iface name"))?;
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

        // Bind to the interface so writes need no per-frame addressing.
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

        Ok(Self {
            fd,
            backend: Backend::Packet,
            mac,
            mtu,
        })
    }

    /// Attach to a persistent tap created by root for this user.
    fn open_tap(name: &str) -> io::Result<Self> {
        // SAFETY: opening the tun clone device; world-accessible on typical
        // systems, and attaching to a user-owned persistent tap needs no
        // capability.
        let fd = unsafe {
            libc::open(
                c"/dev/net/tun".as_ptr(),
                libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        // TUNSETIFF: ifreq = { char name[16]; short flags; ... }.
        let mut ifreq = [0u8; 40];
        let name_bytes = name.as_bytes();
        if name_bytes.len() >= 16 {
            unsafe {
                libc::close(fd);
            }
            return Err(io::Error::other("tap name too long (15 bytes max)"));
        }
        ifreq[..name_bytes.len()].copy_from_slice(name_bytes);
        ifreq[16..18].copy_from_slice(&(IFF_TAP | IFF_NO_PI).to_le_bytes());
        // SAFETY: fd is a tun clone device; ifreq is a valid 40-byte buffer.
        let ret = unsafe { libc::ioctl(fd, TUNSETIFF, ifreq.as_mut_ptr()) };
        if ret < 0 {
            let e = io::Error::last_os_error();
            unsafe {
                libc::close(fd);
            }
            return Err(e);
        }

        // The tap's kernel-side MAC belongs to the HOST endpoint; the sandbox
        // must present a different one. Derive a locally-administered unicast
        // MAC deterministically from it.
        let mut mac = read_mac(name)?;
        mac[0] = (mac[0] | 0x02) & 0xfe;
        mac[5] ^= 0xa5;

        Ok(Self {
            fd,
            backend: Backend::Tap,
            mac,
            mtu: read_mtu(name),
        })
    }

    /// The MAC the sandbox stack presents.
    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// The raw fd, for poll()ing in the drive loop.
    pub fn raw_fd(&self) -> RawFd {
        self.fd
    }
}

impl Drop for HostDevice {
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

/// Read an interface's MTU from sysfs, defaulting to 1500.
fn read_mtu(iface: &str) -> usize {
    std::fs::read_to_string(format!("/sys/class/net/{iface}/mtu"))
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(1500)
}

/// One received frame, owned.
pub struct RxToken {
    frame: Vec<u8>,
}

/// A transmit slot: frames are built in a fresh buffer and written out.
pub struct TxToken {
    fd: RawFd,
}

impl phy::RxToken for RxToken {
    /// Hand the frame to smoltcp's parser.
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.frame)
    }
}

impl phy::TxToken for TxToken {
    /// Build the frame in a scratch buffer, then transmit it verbatim.
    /// `write(2)` works for both backends: a bound AF_PACKET socket sends the
    /// raw frame out its interface, and a tap fd *is* the wire.
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        // SAFETY: `buf` is valid for its length; a short or failed write only
        // drops this frame, which TCP treats as ordinary loss.
        let n = unsafe { libc::write(self.fd, buf.as_ptr().cast(), buf.len()) };
        if n < 0 {
            // Log-worthy but not fatal; smoltcp will retransmit.
            eprintln!("[netstack] frame tx failed: {}", io::Error::last_os_error());
        }
        result
    }
}

impl Device for HostDevice {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken;

    /// Dequeue one frame addressed to us, or `None` if the queue is empty.
    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let mut buf = vec![0u8; self.mtu + 64];
        loop {
            let n = match self.backend {
                Backend::Packet => {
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
                    if n >= 0 && from.sll_pkttype == PACKET_OUTGOING {
                        continue; // our own transmission echoed back
                    }
                    n
                }
                // A tap never echoes and is point-to-point: every frame that
                // arrives is for us.
                Backend::Tap => {
                    // SAFETY: `buf` is valid for its length.
                    unsafe { libc::read(self.fd, buf.as_mut_ptr().cast(), buf.len()) }
                }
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
            let frame = &buf[..n as usize];
            if frame.len() < 14 {
                continue; // runt: shorter than an Ethernet header
            }
            if self.backend == Backend::Packet {
                // A packet socket on a shared medium sees everything; accept
                // only frames for our MAC or broadcast.
                let dst: [u8; 6] = frame[0..6].try_into().unwrap();
                if dst != self.mac && dst != BROADCAST {
                    continue;
                }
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
        // Linux exposes an Ethernet interface's layer-3 MTU in sysfs, while
        // smoltcp expects the complete layer-2 frame length. Include the
        // 14-byte Ethernet header so TCP advertises the native 1460-byte MSS
        // on a 1500-byte IPv4 path instead of an unnecessarily small 1446.
        caps.max_transmission_unit = self.mtu + 14;
        // See the module docs: `Tx` = compute on send, skip verification on
        // receive (offloaded frames carry partial checksums).
        let mut csum = smoltcp::phy::ChecksumCapabilities::default();
        csum.ipv4 = smoltcp::phy::Checksum::Tx;
        csum.tcp = smoltcp::phy::Checksum::Tx;
        csum.udp = smoltcp::phy::Checksum::Tx;
        csum.icmpv4 = smoltcp::phy::Checksum::Tx;
        caps.checksum = csum;
        caps
    }
}
