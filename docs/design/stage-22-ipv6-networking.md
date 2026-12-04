# Stage 22 Design: IPv6 TCP and UDP

## Native Linux Model

Linux preserves the address family selected by `socket(2)` for the lifetime of
an Internet socket. IPv4 syscalls exchange 16-byte `sockaddr_in` values. IPv6
syscalls exchange 28-byte `sockaddr_in6` values containing a network-order
port and flow field, a 128-bit address, and a native-endian scope identifier.
On Ethernet, IPv6 resolves peers with ICMPv6 Neighbor Discovery rather than
IPv4 ARP.

## gVisor Model

gVisor's Sentry owns socket state while its netstack implements IPv4 and IPv6
network protocols. Address families and endpoints remain Sentry-visible;
packets leave through a link endpoint without borrowing the host TCP/IP stack.
Relevant sources include `pkg/tcpip/network/ipv6` and
`pkg/tcpip/header/ipv6.go`.

## Avisor Model

Avisor continues to use smoltcp as its in-Sentry TCP/IP implementation. Stage
22 enables smoltcp's `proto-ipv6` feature and generalizes the existing network
configuration and TCP/UDP operations from `Ipv4Addr` to `IpAddr`.

`SocketEntry` stores an immutable `AF_INET` or `AF_INET6` family. Every
supplied socket address must match it. The Sentry parses both Linux Internet
address structures into one `SockAddrInet` representation and serializes the
family-specific structure for `accept`, `recvfrom`, `recvmsg`,
`getsockname`, and `getpeername`.

Repeated `--net` options that name the same backend and interface are merged
before the host bridge opens. The one smoltcp interface receives one IPv4 and
one IPv6 address plus family-specific default routes. TCP listeners and UDP
sockets bind internally to the concrete address matching their immutable
socket family, so IPv4 and IPv6 can use the same transport port without
colliding. Linux-facing wildcard reporting is preserved independently.

## CLI Configuration

IPv4 syntax remains unchanged:

```text
--net tap:mv4=10.0.0.2/30,10.0.0.1
```

IPv6 uses ordinary colon notation:

```text
--net tap:mv6=fd00::2/64,fd00::1
```

Dual stack repeats `--net` for the same interface:

```text
--net tap:mv0=10.0.0.2/30,10.0.0.1
--net tap:mv0=fd00::2/64,fd00::1
```

The address and gateway must use the same family. Prefixes are validated
against 32 bits for IPv4 and 128 bits for IPv6. Different interfaces or
backends cannot be combined in one container, and only one address of each
family is currently accepted.

## Deliberate Limitations

- One interface can hold one IPv4 and one IPv6 address; multiple interfaces
  and multiple addresses within one family are not implemented.
- IPv4 ICMP ping sockets and the `AF_INET/SOCK_RAW/IPPROTO_ICMP` Echo subset
  used by BusyBox ping are supported. Other raw protocols and ICMPv6 ping
  sockets are not implemented. Raw receives synthesize an option-free IPv4
  header because smoltcp's ICMP endpoint retains the ICMP payload and source,
  but not the incoming IPv4 TTL or identification.
- IPv4-mapped IPv6 address behavior and `IPV6_V6ONLY` are not implemented.
- Scope identifiers are preserved in the ABI but link-local routing does not
  yet select an interface from `sin6_scope_id`.
- Router advertisements, SLAAC, DHCPv6, and privacy addresses are out of
  scope; addresses and gateways are static.

## Verification

`tests/programs/ipv6_tcp_udp.c` opens `AF_INET6` TCP and UDP clients and
servers. The integration harness creates a `/64` veth pair, exchanges traffic
in both directions between `prefix::1` and sandbox address `prefix::2`, and
verifies data plus 28-byte address reporting.

`tests/programs/dual_stack_bind.c` reproduces Redis's startup pattern by
binding IPv6 and IPv4 wildcard TCP listeners to the same port after two
same-interface `--net` options.
