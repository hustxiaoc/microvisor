# Stage 3 — Network Stack

> **Status:** ✅ complete (milestone passed 2026-12-01)
> **Commit:** [`95b0876` — Stage 3: network stack — smoltcp + AF_PACKET bridge, sockets, poll](https://github.com/provon/avisor/commit/95b0876e4dac1ea3b9681a62acf7674740dc1cd7)
> **Plan reference:** [`docs/LEARNING_PLAN.md` → Stage 3](../LEARNING_PLAN.md)
> **Prerequisite reading:** [`stage-2-file-system.md`](stage-2-file-system.md)

Stage 3 gives the sandbox real TCP/UDP sockets that terminate **inside the Sentry**:
a `smoltcp`-based netstack bridges to a host interface through `AF_PACKET`, socket
syscalls are virtualized like everything else, and `poll` aggregates sockets, files,
and stdio. Traffic never touches the Gofer.

---

## 1. The milestone, verified

A static HTTP client inside the sandbox fetched `/index.html` from a server on the
host side of a veth pair — `HTTP/1.0 200 OK`. Host-side `tcpdump` shows the whole
conversation arriving via the NIC:

```text
10.202.0.2.49152 > 10.202.0.1.38080: Flags [S]                     ← our SYN
10.202.0.1.38080 > 10.202.0.2.49152: Flags [S.]                    ← SYN-ACK
10.202.0.2.49152 > 10.202.0.1.38080: Flags [.], ack 1              ← handshake done
10.202.0.2.49152 > 10.202.0.1.38080: Flags [P.], length 46         ← GET /index.html
10.202.0.1.38080 > 10.202.0.2.49152: Flags [FP.], length 15        ← body + FIN
```

## 2. Concepts learned

### 2.1 The layering: syscall semantics vs protocol semantics

The socket layer splits cleanly in two, and keeping the halves separate is the whole
design (gVisor's `pkg/sentry/socket` does the same):

- **The Sentry owns fd semantics**: the fd table entry, the syscall-level lifecycle
  (`Fresh`/`Bound`/`Listening`/`Connecting`/`Connected`), non-blocking flags,
  `SO_ERROR`, `accept()`'s new-fd bookkeeping, sockaddr marshalling.
- **smoltcp owns protocol semantics**: handshakes, retransmission, windows, ARP,
  buffers.

smoltcp is *poll-driven*: nothing advances unless `iface.poll()` runs, and
`poll_delay()` says when a timer next needs attention. Blocking syscalls therefore
share one drive loop: poll → check socket state → sleep on the packet fd (bounded by
`poll_delay` and the deadline) → repeat. Stage 3 drives lazily from inside syscalls
(the sandbox is single-threaded, so one operation is outstanding at most); Stage 4's
servers will need a reactor that also runs *between* syscalls.

### 2.2 AF_PACKET and the "why no RSTs" design

`AF_PACKET`/`SOCK_RAW` hands us complete Ethernet frames on a chosen interface
(`CAP_NET_RAW` required). Two details make the design work without iptables:

- **Our MAC is the interface's own MAC** — frames to it arrive without promiscuous
  mode, and the switch/host already know where it lives.
- **The sandbox's IP is NOT assigned to any kernel interface.** When the host kernel
  sees packets for it, it drops them silently (not local, forwarding off) — it never
  generates RSTs, because as far as its TCP is concerned those packets don't exist.
  (Running a user-space stack on the *host's own* IP is what forces gVisor's
  documented iptables RST-suppression dance; we avoid it by construction.)

Receive-side hygiene: a packet socket sees its own transmissions
(`sll_pkttype == PACKET_OUTGOING`) — they must be filtered out or every state
machine eats its own output.

### 2.3 CHECKSUM_PARTIAL: the bug that taught us offload

The first connect stalled: tcpdump showed our SYN leave and the SYN-ACK return, yet
smoltcp retransmitted forever. `strace` on the packet fd showed the SYN-ACK *was*
being read — so smoltcp was dropping it. The reason: **veth (like most NICs) uses TX
checksum offload.** The sending kernel leaves the TCP checksum unfilled
(`CHECKSUM_PARTIAL`) because it expects the *receiving hardware* to complete it.
There is no receiving hardware here — we are it. smoltcp, verifying checksums by
default, correctly judged every offloaded frame corrupt.

The fix is to declare the offload in the device capabilities:
`Checksum::Tx` = "compute on send, don't verify on receive"
(`device.rs::capabilities`). This is the standard fix every user-space stack
discovers; the diagnostic path (tcpdump shows both sides → strace shows the frame
arriving → therefore the drop is in the stack → checksums) is the transferable
skill.

### 2.4 WAN reordering and bridge metadata

Package downloads exposed two assumptions that local echo tests did not:

- Linux reports a network interface's layer-3 MTU in sysfs, while smoltcp's
  Ethernet device capability includes the 14-byte Ethernet header. Passing
  `1500` through unchanged advertised an unnecessarily small 1446-byte TCP
  MSS. The bridge now reports `1514`, producing the normal 1460-byte IPv4 MSS.
- smoltcp defaults to four discontiguous receive ranges. A reordered WAN flow
  can have more than four holes before the missing segments arrive; additional
  valid segments are then discarded and must be retransmitted. Avisor enables
  the bounded 16-range assembler option, which handles the observed internet
  path without introducing unbounded receive metadata.

The TCP receive and transmit queues are 512 KiB. This advertises a scaled
window large enough for moderate-RTT package downloads while the assembler
retains reordered data until the holes are filled. In a fixed-server
1,915,672-byte download, the combined change reduced Avisor from
9.7–16.8 seconds (including timeout outliers) to 3.1–5.8 seconds, close to the
interleaved native 3.2–7.5-second range. A host-local 16 MiB transfer sustained
approximately 240 MB/s, confirming that syscall interception and the TAP path
were not the limiting factor.

An end-to-end APT run has a separate cost that this TCP change cannot remove.
A cached `apt-get update` can still take roughly 43 seconds because APT starts
many dynamically linked HTTP, shell, `apt-key`, and `gpgv` helpers. Avisor's
Stage 6 private file mappings eagerly read each requested shared-library
extent through 9P, copy it through the staging area, signal the target, map
anonymous pages, and apply protections. A 20-second traced update observed
1,544 staged file mappings representing 417 MiB of repeated mapping payload.
This is loader/filesystem virtualization overhead, not a blocked TCP syscall:
the three cached HTTP `304 Not Modified` responses completed immediately.
Removing that remaining cost requires a coherent reusable executable-page
cache or another loader design; it should not be hidden behind unsafe host
file mappings that bypass the Gofer.

### 2.5 Removing the last filter hole: pidfd_getfd

Stages 1–2 allow-listed `sendmsg` so the child could hand the notification fd to the
parent over SCM_RIGHTS — the sandbox's only unmediated syscall, and a blocker for
virtualizing `sendmsg` itself. Stage 3 replaces it: the child writes the fd *number*
into a `MAP_SHARED` page (shared memory needs no syscall), and the parent steals the
fd with `pidfd_getfd(2)`. Ordering is deadlock-free by construction: the child's
first post-filter syscall (`close(notify_fd)`) blocks until answered, and the parent
steals the fd before the worker pool starts. **The filter allow-list is now empty.**

### 2.5 poll(2) over heterogeneous fds

`poll` snapshots per-fd readiness — smoltcp sockets (`can_recv`/`can_send`, with EOF
surfacing as readable), regular files (always ready, per POSIX), stdio (a native
zero-timeout poll) — and when nothing is ready, sleeps on the union of interesting
host fds (the packet fd + stdio), capped at 100 ms so netstack timers get serviced.
`ppoll` differs only in the timespec; its sigmask is ignored until Stage 4 signals.

### 2.6 accept() with a one-deep queue

smoltcp's listening socket *becomes* the connection, so `accept` is a swap: the
established socket moves to the new fd, and a fresh socket is put to `listen` on the
same port for the next client. The documented cost: backlog > 1 is not honored.

## 3. What was built

| Component | File | Role |
|---|---|---|
| Device | `netstack/src/device.rs` | AF_PACKET ↔ smoltcp `Device`: RX filter, TX builder, checksum capabilities |
| Stack | `netstack/src/stack.rs` | Interface config, socket set, ephemeral ports, drive loop, TCP/UDP ops |
| Socket ABI | `abi/src/socket.rs` | `sockaddr_in`, `pollfd`, constants — parse/serialize, unit-tested |
| Handlers | `sentry/src/sock.rs` | The socket syscall family + poll/ppoll (second `impl Kernel`) |
| fd table | `sentry/src/fs.rs` | `FdEntry::Socket` with syscall-level state |
| Handoff | `sentry/src/supervisor.rs` | Shared-page + `pidfd_getfd`; empty filter allow-list |
| Tests | `tests/syscalls.rs`, `http.c`, `udp_echo.c` | veth harness under `sudo -n` (skips cleanly), HTTP + UDP echo |

## 4. How to run and verify

```sh
cargo build --workspace && cargo test --workspace    # 26 tests (net tests skip without sudo)

# Manual milestone:
sudo ip link add mv0 type veth peer name mv1
sudo ip link set mv0 up; sudo ip link set mv1 up
sudo ip addr add 10.0.0.1/30 dev mv0
python3 -m http.server 8080 --bind 10.0.0.1 &        # any server on the host side
cc -static -O2 -o /tmp/http tests/programs/http.c
sudo ./target/debug/avisor run --net mv1=10.0.0.2/30 /tmp/http 10.0.0.1 8080 /
sudo tcpdump -i mv0 -n 'tcp port 8080'               # watch the flow
sudo ip link del mv0
```

For internet access, point `--net` at a real interface with an unused LAN IP and a
gateway: `--net eth0=192.168.1.99/24,192.168.1.1` (the same no-RST property holds).

## 5. Known limitations (full list in `docs/syscalls.md`)

- IPv4 only at Stage 3 (IPv6 arrives in Stage 22); one pending connection per
  listener; `setsockopt` is a no-op;
  no ancillary data in `sendmsg`/`recvmsg`.
- The stack is driven lazily (from syscalls): packets arriving while the sandbox
  computes sit in the kernel's packet-socket queue until the next socket call.
  Stage 4's servers need a reactor thread — the design anticipates it.
- Ephemeral ports are a wrapping counter with no in-use check.
- `poll`'s inner sleep is capped at 100 ms rather than computed exactly from
  `poll_delay` (simple and correct; slightly coarse).

## 6. Self-check questions

1. Why does using the interface's own MAC (instead of a fake one) avoid promiscuous
   mode, and why does using an *unassigned* IP avoid kernel RSTs?
2. A SYN-ACK arrives (tcpdump proves it) but the connection stalls. Walk the
   diagnostic path that isolates the cause to checksum offload.
3. Why must `PACKET_OUTGOING` frames be filtered on receive?
4. How does the `pidfd_getfd` handoff avoid the deadlock that a naive
   "child closes the fd, then parent steals it" order would cause?
5. smoltcp's listening socket becomes the connection on accept. What must the
   syscall layer do to keep accepting, and what limitation does that imply?
6. Why is `lseek`-style offset state unnecessary for sockets but `SO_ERROR` state
   is necessary?

## 7. What Stage 4 builds on this

Stage 4 brings processes and events: `clone`/`fork`/`execve` under supervision,
`wait4`, a virtual signal table, full `epoll` (plus `eventfd`/`timerfd`/
`signalfd`), and a netstack reactor so servers receive between syscalls. The
milestone: `sh -c 'cat file | tr a-z A-Z > out'` and an epoll echo server inside the
sandbox. Reading first: `man 2 clone`, `man 7 signal`, `man 7 epoll`, and gVisor's
`pkg/sentry/kernel`.
