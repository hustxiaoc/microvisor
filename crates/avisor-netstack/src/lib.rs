//! Avisor's user-space TCP/IP stack.
//!
//! This crate is the equivalent of gVisor's
//! [`pkg/tcpip`](https://github.com/google/gvisor/tree/master/pkg/tcpip) with
//! one deliberate shortcut: instead of writing a TCP/IP implementation from
//! scratch we embed [`smoltcp`] and concentrate on the two things gVisor's
//! netstack also owns — the *host bridge* and the *socket API surface*:
//!
//! - [`device`]: an `AF_PACKET`-based `smoltcp::phy::Device`. Frames the
//!   sandbox sends leave through a real host interface; IPv4 ARP and IPv6
//!   Neighbor Discovery resolve peers before frames reach smoltcp. Traffic
//!   never touches the Gofer
//!   (files) or the host kernel's TCP/IP stack (which silently drops the
//!   sandbox's packets because their destination IP is not a local address —
//!   the same reason there are no stray RSTs).
//! - [`stack`]: the `NetStack` — IPv4 or IPv6 interface configuration
//!   (sandbox IP, MAC, optional same-family gateway), the smoltcp socket set,
//!   and *driving*: blocking
//!   socket operations loop `iface.poll()` and sleep on the packet fd until
//!   the operation completes or its deadline passes.
//!
//! Stage 3 drives the stack lazily, from inside socket syscalls (the sandbox
//! is single-threaded, so at most one operation is outstanding). A background
//! reactor arrives with Stage 4's servers, which must receive between calls.

pub mod device;
pub mod stack;

pub use device::{Backend, HostDevice};
pub use stack::{NetAddress, NetConfig, NetStack, TcpRecv};

/// smoltcp socket handle, re-exported so the Sentry can name fd entries.
pub use smoltcp::iface::SocketHandle;
