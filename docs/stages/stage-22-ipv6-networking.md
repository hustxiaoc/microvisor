# Stage 22 — IPv6 TCP and UDP

## Concepts Learned

IPv6 is not only a wider address field. Ethernet peers are resolved through
ICMPv6 Neighbor Solicitation and Advertisement messages instead of ARP, Linux
uses a different socket-address structure, and default routes are installed
through a distinct routing API.

The socket's address family is also part of its identity. A runtime must not
parse an IPv6 address and pass it to an IPv4 descriptor merely because both
can fit in a generic internal endpoint.

## What Was Built

- Enabled smoltcp's IPv6 protocol implementation.
- Generalized `NetConfig`, TCP endpoints, UDP endpoints, receive sources, and
  configured source reporting to `std::net::IpAddr`.
- Added IPv6 CIDR and gateway parsing to `--net`.
- Made `--net` repeatable for one backend/interface and merged one IPv4 plus
  one IPv6 address into the same smoltcp interface.
- Added Linux `sockaddr_in6` parsing and serialization, including flow and
  scope fields.
- Stored `AF_INET` or `AF_INET6` on every Internet socket and rejected
  mismatched addresses.
- Added bidirectional IPv6 TCP and UDP client/server integration coverage over
  a real veth pair.

## End-to-End Flow

For dual stack:

```bash
avisor run \
  --net 'tap:mv0=10.0.0.2/30,10.0.0.1' \
  --net 'tap:mv0=fd00::2/64,fd00::1' \
  PROGRAM
```

the CLI merges both addresses before opening `mv0`. `NetStack` installs both
CIDRs and both default routes in one smoltcp interface. An
`socket(AF_INET6, ...)` call creates an ordinary smoltcp TCP or UDP socket but
records `AF_INET6` in the Sentry fd table.

`connect`, `sendto`, and `sendmsg` copy a 28-byte `sockaddr_in6` from guest
memory and reject a family mismatch. smoltcp performs Neighbor Discovery and
transmits IPv6 packets through AF_PACKET or TAP. Receive and name syscalls
serialize their endpoints back into 28-byte `sockaddr_in6` values.

## Run and Verify

Run the focused tests:

```bash
cargo test -p avisor-abi socket::tests -- --nocapture
cargo test --test syscalls ipv6_tcp_udp_through_netstack \
  -- --nocapture --test-threads=1
```

For a manual TAP setup:

```bash
sudo ip tuntap add dev mv6 mode tap user "$USER"
sudo ip -6 addr add fd00::1/64 dev mv6 nodad
sudo ip link set mv6 up

./target/debug/avisor run \
  --net 'tap:mv6=10.0.0.2/30,10.0.0.1' \
  --net 'tap:mv6=fd00::2/64,fd00::1' \
  PROGRAM
```

## Known Limitations

- One network attachment supports one IPv4 and one IPv6 address. Multiple
  interfaces and additional addresses within one family are not configurable.
- ICMPv6 ping, raw IPv6 sockets, IPv4-mapped IPv6 addresses, `IPV6_V6ONLY`,
  SLAAC, and DHCPv6 are not implemented.
- Link-local scope identifiers are encoded and decoded but not used for
  interface selection.

The detailed rationale is in
[`docs/design/stage-22-ipv6-networking.md`](../design/stage-22-ipv6-networking.md).
The implementation landed in
[commit `00ccf54`](https://github.com/provon/avisor/commit/00ccf54).
