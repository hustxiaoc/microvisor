# Avisor

> A user-space kernel built for AI agents — gVisor's ideas, from scratch, in Rust.
> Intercept. Virtualize. Isolate. — without leaving user space.

[![status](https://img.shields.io/badge/status-early%20development-orange)]()
[![rust](https://img.shields.io/badge/rust-1.75%2B-blue)]()
[![license](https://img.shields.io/badge/license-MIT%2FApache--2.0-green)]()

**Avisor** is a user-space kernel **built for AI agents**: a from-scratch Rust
reimplementation of the core ideas behind [gVisor](https://gvisor.dev). AI agents
increasingly write *and execute* their own code — code no human has reviewed. That code
deserves the same suspicion as any untrusted workload, yet the usual answers fit poorly:
containers share the host kernel with it, and microVMs charge a heavy tax per sandbox.
Avisor takes the third path gVisor proved: run unmodified Linux binaries behind a
user-space kernel that intercepts every system call, virtualizes the resources they
touch, and exposes only a narrow, auditable surface to the host kernel — so an agent can
be fully productive inside while the host stays out of reach.

It is built learning-first — every subsystem is reimplemented from scratch, in the open,
for the sake of understanding it — and it is **not yet** a hardened security boundary
(see [Status & Limitations](#status--limitations)). The destination is a sandbox you can
point an agent at by default; the method is to earn that, stage by stage.

The name reads both ways: **a**pp **visor** — a user-space kernel supervising
applications — and **agent** **visor** — a sandbox for running agent workloads.
Avisor was formerly known as *microvisor*.

---

## Table of Contents

- [Why](#why)
- [Architecture](#architecture)
- [Key Design Decisions](#key-design-decisions)
- [Project Layout](#project-layout)
- [Roadmap](#roadmap)
- [Compatibility](#compatibility)
- [Getting Started](#getting-started)
- [Status & Limitations](#status--limitations)
- [Prior Art & Reading List](#prior-art--reading-list)
- [License](#license)

---

## Why

AI agents have turned "run code nobody reviewed" from an edge case into the default
workload: an agent writes a script, executes it, reads the output, and iterates. Whatever
runs that loop must assume the code is hostile — to the file system, to the network, and
to the host kernel itself. Sandboxing for agents has to be **cheap** (a fresh sandbox per
task, per tool call, per retry), **compatible** (real binaries, real shells, real Python),
and **isolated** (a bug in the sandboxed code must not become a bug in the host).

gVisor demonstrates that the Linux syscall interface can be re-implemented in user space,
shrinking the host kernel attack surface from "every syscall a container makes" to
"a handful of mediated operations" — precisely the isolation profile the agent workload
wants, at process cost rather than VM cost. Most of us read about it; very few build one.

Avisor exists to answer the question *"what does it actually take?"* for every subsystem,
with the agent runtime as the intended tenant:

- How do you **intercept** syscalls without the cost of `ptrace`?
- How do you present a **virtual file system** without the Sentry ever touching host files directly?
- How do you implement a **TCP/IP stack** that speaks real sockets to unmodified programs?
- Where exactly is the **security boundary**, and what leaks through it?

The goal is breadth over perfection: cover most common real-world scenarios
(shell scripts, file I/O, network clients, multi-process programs — the daily diet of an
AI agent) well enough to learn from each one.

---

## Architecture

Avisor follows gVisor's split-process model: a **Sentry** that acts as the user-space
kernel, and a **Gofer** that proxies file I/O on its behalf.

```
┌──────────────────────────────────────────────────────────────┐
│                    Sandboxed Process(es)                     │
│                (unmodified x86_64 Linux binaries)            │
└───────────────────────────┬──────────────────────────────────┘
                            │  syscalls
                   ┌────────▼─────────┐
                   │  seccomp filter  │   SECCOMP_RET_USER_NOTIF
                   └────────┬─────────┘
                            │  notifications
┌───────────────────────────▼──────────────────────────────────┐
│                       Sentry (avisor-sentry)             │
│                                                              │
│   ┌───────────┐  ┌────────────┐  ┌───────────┐  ┌─────────┐  │
│   │  syscall  │  │  virtual   │  │  virtual  │  │ signal  │  │
│   │ dispatch  │  │  fd table  │  │  VFS/path │  │  table  │  │
│   └───────────┘  └────────────┘  └───────────┘  └─────────┘  │
│                                                              │
│   ┌──────────────────────┐      ┌──────────────────────────┐ │
│   │  9P client (2000.L)  │      │   netstack (smoltcp)     │ │
│   └──────────┬───────────┘      └────────────┬─────────────┘ │
└──────────────┼───────────────────────────────┼───────────────┘
               │ 9P over Unix socket           │ AF_PACKET
        ┌──────▼───────┐                ┌──────▼───────┐
        │    Gofer     │                │  Host NIC    │
        │ (host FS)    │                └──────────────┘
        └──────────────┘
```

| Component | Role | Privilege |
| :--- | :--- | :--- |
| **Sentry** | User-space kernel: syscall dispatch, VFS, fd tables, signals, netstack | Unprivileged, never opens host files directly |
| **Gofer** | File I/O proxy: serves 9P2000.L requests against a sandbox root | Slightly higher, filesystem-only |
| **Netstack** | In-Sentry TCP/IP stack bridging `AF_PACKET` to virtual sockets | Unprivileged (`CAP_NET_RAW` for `AF_PACKET`) |

---

## Key Design Decisions

### 1. `seccomp-notify` instead of `ptrace`

`ptrace`-based sandboxes pay a full context switch per syscall and serialize multi-threaded
workloads. Avisor uses `SECCOMP_RET_USER_NOTIF`:

- The kernel delivers intercepted syscalls as **notifications** to a listener.
- A tokio runtime (worker threads sized to CPU count) services them as async tasks,
  one spawned task per trapped syscall.
- A small pending-syscall reactor task parks deadline/readiness waits without
  occupying dispatch tasks.
- Syscalls that are not interesting can be allowed outright by the filter, keeping the
  hot path fast.

`ptrace` is kept only as a fallback for edge cases (e.g. `PTRACE_EVENT`-style needs), not
as the primary mechanism.

### 2. Strict Sentry / Gofer separation

The Sentry holds the seccomp filter and dispatches syscalls, but **never performs file I/O
against the host**. Every `open`, `read`, `stat`, `getdents` is translated into a 9P2000.L
message and sent to the Gofer over a Unix socket.

This is the single most important lesson from gVisor: the security value comes from
*removing capability*, not from adding checks.

### 3. One tokio runtime, per-task dispatch

The Sentry services every trapped syscall as a task on one tokio multi-thread runtime
(worker threads sized to `num_cpus()`), built explicitly after the supervisor's forks —
no `#[tokio::main]`. A single `AsyncFd` accept task dequeues notifications: with one
consumer, `SECCOMP_IOCTL_NOTIF_RECV` cannot block after readiness, so the old dequeue
mutex disappears. Each notification is dispatched by its own spawned task; in-flight
work is naturally bounded because a guest thread blocks until its syscall is answered.
Syscalls that only wait park in one dedicated reactor task (started with
`nanosleep`/`clock_nanosleep` in Stage 12), the netstack pump is another task, and
unbounded host I/O (fsync, dup'd-tty reads) runs on the blocking pool. The Gofer stays
a synchronous single-threaded process; `OpenFile` clunks are queued so `Drop` never
blocks.

This keeps the implementation debuggable with `gdb`/`strace` while matching gVisor's
real shape (goroutines + netpoller). Stage 21 replaced the original blocking worker
pool; see `docs/design/stage-21-async-runtime.md`.

### 4. `smoltcp` as the network engine

Rather than writing a TCP/IP stack from scratch, Avisor embeds
[`smoltcp`](https://github.com/smoltcp-rs/smoltcp) and bridges it to the host through
`AF_PACKET` sockets. Socket syscalls (`socket`, `bind`, `listen`, `connect`, `sendto`,
`recvfrom`) are mapped onto `smoltcp` socket operations. Network traffic never passes
through the Gofer.

### 5. Learning-first scope

Every subsystem is implemented well enough to run real programs, then documented with
notes on what gVisor does differently and why. The code favors clarity over cleverness:
explicit dispatch tables, exhaustive `match` arms, and comments that link back to the
corresponding gVisor source.

---

## Project Layout

```
avisor/
├── crates/
│   ├── avisor-abi/       # syscall numbers, structs, errno, ioctl constants
│   ├── avisor-sentry/    # user-space kernel, physically grouped by subsystem
│   ├── avisor-gofer/     # 9P2000.L file server over Unix socket
│   ├── avisor-netstack/  # smoltcp bridge + AF_PACKET host access
│   ├── avisor-egress/    # HTTPS egress gateway: TLS-terminating forward proxy
│   └── avisor-cli/       # `avisor run <binary> [args...]`
├── tests/
│   ├── syscalls/             # per-syscall integration tests
│   └── programs/             # real binaries: sh, cat, curl, ...
└── docs/
    ├── design/               # subsystem design notes & gVisor comparisons
    └── syscalls.md           # compatibility matrix
```

Suggested crate naming keeps each subsystem independently testable and lets you replace,
say, the netstack without touching the Sentry core.

Within `avisor-sentry/src`, implementation files are grouped by responsibility:

| Directory | Responsibility |
| :--- | :--- |
| `runtime/` | Supervisor, seccomp platform, pending-syscall reactor, and managed-container control |
| `kernel/` | Syscall dispatch, task/process state, virtual PIDs, signals, clocks, and ioctl handling |
| `filesystem/` | Virtual descriptors, VFS/path resolution, 9P client, synthetic filesystems, and pollable objects |
| `loader/` | ELF loading, in-process exec, memory arenas, and vDSO support |
| `network/` | Internet and Unix socket syscall virtualization |
| `container/` | Declarative container configuration and preparation |

`avisor-sentry/src/lib.rs` is a compatibility facade: explicit `#[path]`
declarations keep established public paths such as `avisor_sentry::sock` and
`avisor_sentry::supervisor` stable even though their implementation files live
in subsystem directories. This separates source navigation from API evolution
and lets future refactors proceed one subsystem at a time.

---

## Roadmap

The phases below are summarized here; the full multi-stage learning plan — with the
concepts to study, per-stage tasks, milestones, and reading material — lives in
[`docs/LEARNING_PLAN.md`](docs/LEARNING_PLAN.md). Working rules for anyone (human or
agent) contributing to this repo are in [`AGENTS.md`](AGENTS.md).

### Phase 1 — Minimal viable kernel
- [ ] ELF loader: map `PT_LOAD` segments into the sandbox address space
- [ ] Install `seccomp` filter routing syscalls to `USER_NOTIF`
- [ ] Syscall dispatch skeleton (`SYS_*` → handler)
- [ ] Minimal syscall set: `exit`, `exit_group`, `write`, `writev`, `brk`, `mmap`, `munmap`, `arch_prctl`
- [ ] Toy virtual memory allocator (linear, no host `mmap` yet)
- **Milestone:** a static binary prints `hello` and exits

### Phase 2 — File system virtualization
- [ ] Gofer: 9P2000.L server over Unix socket
- [ ] Sentry: minimal 9P client
- [ ] Virtual fd table (`fd` → 9P `fid`)
- [ ] Path resolution and sandbox root confinement
- [ ] Syscalls: `openat`, `read`, `close`, `fstat`, `getdents64`, `lseek`
- **Milestone:** `cat /etc/hostname` and `ls` run inside the sandbox

### Phase 3 — Network stack
- [ ] Embed `smoltcp`, create virtual interface
- [ ] `AF_PACKET` bridge to host NIC
- [ ] Syscalls: `socket`, `bind`, `listen`, `connect`, `sendto`, `recvfrom`, `shutdown`
- [ ] `poll`/`epoll` aggregation over packet fds and internal queues
- **Milestone:** a minimal TCP client fetches an HTTP response

### Phase 4 — Processes, signals, compatibility
- [ ] `clone` / `fork` / `execve` under notification supervision
- [ ] Virtual signal table: `rt_sigaction`, `rt_sigprocmask`, `kill`, `tgkill`
- [ ] `epoll` / `poll` full implementation
- [ ] Static `/proc` and `/sys` stubs, then dynamic generation
- **Milestone:** a multi-process shell script and a simple `epoll` server run

### Phase 6 — Dynamic binaries and file-backed mappings
- [x] Parse and load `PT_INTERP`
- [x] Publish correct `AT_BASE` and `AT_ENTRY` auxiliary-vector values
- [x] Gofer-backed snapshot `mmap` with `MAP_FIXED` segment overlays
- [x] Dynamic startup and dynamic `execve` integration tests
- [x] Real `/bin/echo` and `/usr/bin/python3.11` smoke tests
- **Milestone:** dynamically linked glibc programs load their interpreter and
  shared libraries without giving the sandbox a host file descriptor

---

## Compatibility

| Scenario | Phase | Status |
| :--- | :--- | :--- |
| Static "hello world" | 1 | ✅ passing |
| Dynamic "hello world" | 6 | ✅ passing (startup and `execve`) |
| System `/bin/echo` | 6 | ✅ passing |
| System Python 3.11 | 6 | ✅ passing (`-c` smoke test) |
| Static memory exerciser (brk/mmap/munmap) | 1 | ✅ passing |
| `echo`, `true`, `false` (static builds) | 1 | 🟡 works for static binaries |
| `cat`, `ls`, `head` | 2 | ✅ passing (cat, ls) |
| Path confinement (`..`, symlink escapes) | 2 | ✅ tested |
| Shell scripts (`sh -c`) | 4 | ✅ passing (minish pipeline) |
| TCP client (HTTP GET) | 3 | ✅ passing |
| UDP client (echo) | 3 | ✅ passing |
| Multi-process programs | 4 | ✅ passing (fork/exec/wait, signals) |
| `epoll`-based servers | 4 | ✅ passing (2 concurrent connections) |
| `busybox sh` smoke suite | 5 | ✅ passing (file ops, pipes, signals, job control, `nc`) |
| Interactive `busybox sh` (pty, job control, Ctrl-C) | 5 | ✅ passing |
| Terminal programs (isatty, winsize, raw mode) | 5 | ✅ passing (via pty) |
| `statx`, `select`, `mremap`, `memfd` | 5 | ✅ passing |
| Dynamic ELF + shared libraries | 6 | ✅ passing (python3.11) |
| Threads (pthread, Python threading) | 7 | ✅ passing |
| tmpfs + enumerable /proc, /dev | 8 | ✅ passing |
| Coherent MAP_SHARED mmap (page cache) | 11 | ✅ passing |

Legend: ⬜ planned · 🟡 in progress · ✅ passing

The matrix is generated from `tests/programs/` and updated as phases land.
See [`docs/syscalls.md`](docs/syscalls.md) for per-syscall coverage.

---

## Getting Started

### Prerequisites

- Linux kernel **5.9+** (`SECCOMP_RET_USER_NOTIF` with `SECCOMP_USER_NOTIF_FLAG_CONTINUE`)
- Rust **1.75+**
- `CAP_NET_RAW` (or run under `sudo`) for Phase 3+
- `x86_64` only for now; `aarch64` is a stretch goal

### Build

```bash
git clone https://github.com/provon/avisor
cd avisor
cargo build --release
```

### Run a sandbox

```bash
# Stage 1+: run a *statically linked* x86_64 binary
# (build one: cc -static -O2 -o hello tests/programs/hello.c)
cargo run --release -p avisor-cli -- run ./hello

# With a container root, the binary path resolves INSIDE --root (like runsc):
# absolute symlinks stay confined, and PT_INTERP is loaded from the rootfs.
cargo run --release -p avisor-cli -- run --root /path/to/rootfs /bin/sh

# Stage 16: a systematic container environment — identity, workdir, managed
# /etc files, writable tmpfs scratch space on a read-only root:
cargo run --release -p avisor-cli -- run \
    --root /path/to/rootfs --hostname agentbox --workdir /work \
    --read-only --tmpfs /tmp --env GREETING=hi /bin/sh

# Stage 17: the guest is root (rootless container) — id says uid=0(root),
# files it owns list as root:root, and nothing on the host gains privilege:
cargo run --release -p avisor-cli -- run --root /path/to/rootfs /bin/bash
# root@avisor:/# id
# uid=0(root) gid=0(root) groups=0(root)
```

Dynamic binaries are supported: the loader reads `PT_INTERP` from the
sandbox root and runs the interpreter first (glibc and musl both work).

### Networking without sudo

The netstack bridges to the host through one of two backends
(`--net [tap:]IFACE=CIDR[,GW]`):

- **AF_PACKET** (default) needs `CAP_NET_RAW`. Either prefix with `sudo`, or
  grant the capability to the binary once per build:

  ```bash
  sudo setcap cap_net_raw+ep target/debug/avisor
  ./target/debug/avisor run --net mv1=10.0.0.2/30 ./http ...
  ```

  (Rebuilding replaces the file and drops the capability — re-run `setcap`.)

- **TUN/TAP (`tap:` prefix)** runs with **no privileges at all** after a
  one-time setup by root, which creates a persistent tap owned by you:

  ```bash
  # once, as root:
  sudo ip tuntap add dev mv-tap mode tap user $USER
  sudo ip addr add 10.0.0.1/30 dev mv-tap
  sudo ip link set mv-tap up

  # forever after, no sudo:
  ./target/debug/avisor run --net tap:mv-tap=10.0.0.2/30 ./http 10.0.0.1 8080 /
  ```

  The tap persists across runs (`sudo ip link del mv-tap` removes it). For
  internet access rather than host-local services, configure the host as the
  sandbox's gateway and permit/NAT the forwarded traffic:

  ```bash
  sudo sysctl -w net.ipv4.ip_forward=1
  sudo iptables -A FORWARD -i mv-tap -o eth0 -j ACCEPT
  sudo iptables -A FORWARD -i eth0 -o mv-tap \
    -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
  sudo iptables -t nat -A POSTROUTING -s 10.0.0.0/30 -o eth0 -j MASQUERADE

  ./target/debug/avisor run \
    --net tap:mv-tap=10.0.0.2/30,10.0.0.1 \
    /usr/bin/ping -c 1 baidu.com
  ```

  Replace `eth0` with the host's actual egress interface. These iptables
  rules modify host networking policy and are intentionally not installed
  by Avisor.

### Debug

The Sentry logs every intercepted syscall at `TRACE` level:

```bash
RUST_LOG=avisor=trace cargo run -p avisor-cli -- run /bin/echo hi
```

To keep the terminal clean and persist the log, send the trace lines (Sentry
and Gofer alike) to a file instead — no `RUST_LOG` needed:

```bash
cargo run -p avisor-cli -- run --trace-log /tmp/mv.trace /bin/echo hi
```

Compare against native execution to see exactly which calls are virtualized:

```bash
strace -f /bin/echo hi > native.log 2>&1
# vs. Avisor's trace output
```

---

## Status & Limitations

**Early development.** Expect breakage, incomplete syscall coverage, and API churn.

Known limitations by design:

- **Not a security boundary yet.** Agent workloads are the destination, not the current
  state: today Avisor is a learning project — do not use it to run untrusted code.
  gVisor's production hardening took years; this does not attempt it (yet).
- **x86_64 only** at present.
- **No GPU / device passthrough**, no `io_uring`, no `userfaultfd`, no nested virtualization.
- **Single sandbox per Sentry process** initially; multi-sandbox isolation is future work.
- **Performance is not a goal.** Correctness and observability are.

---

## Prior Art & Reading List

- **[gVisor](https://github.com/google/gvisor)** — the reference implementation. Read the
  `pkg/sentry/` tree alongside this code.
- **[Syd](https://github.com/sydbox/sydbox)** — a Rust `seccomp-notify` sandbox; the closest
  architectural sibling to Avisor's interception model.
- **[DragonOS](https://github.com/DragonOS-Community/DragonOS)** — a Rust OS kernel with
  Linux ABI compatibility; useful reference for individual subsystems.
- **[Firecracker](https://github.com/firecracker-microvm/firecracker)** — a different
  isolation paradigm (microVM), valuable for contrast.
- **[smoltcp](https://github.com/smoltcp-rs/smoltcp)** — the user-space TCP/IP stack used here.
- gVisor's [Sentry design doc](https://gvisor.dev/docs/architecture_guide/) and the
  [9P2000.L protocol](https://github.com/chaos/diod/blob/master/protocol.md).

Reading order that worked for this project: pick **one** gVisor subsystem (VFS or netstack),
follow a single syscall end-to-end, then read Avisor's equivalent crate and note every
place the design diverges and why.

---

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion
in this project by you, as defined in the Apache-2.0 license, shall be dual licensed as above,
without any additional terms or conditions.
