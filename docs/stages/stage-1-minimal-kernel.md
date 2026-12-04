# Stage 1 — Minimal Viable Kernel

> **Status:** ✅ complete (milestone passed 2026-12-01)
> **Commit:** [`bdddb46` — Stage 1: minimal viable kernel — static binaries run under full supervision](https://github.com/provon/avisor/commit/bdddb46c82f822d3718376ad943029de540b1ba0)
> **Plan reference:** [`docs/LEARNING_PLAN.md` → Stage 1](../LEARNING_PLAN.md)
> **Prerequisite reading:** [`stage-0-foundations.md`](stage-0-foundations.md)

Stage 1 turns the Stage 0 single-syscall demo into a minimal user-space kernel: a
static x86_64 binary is loaded by *our* code (not `execve`), every syscall it makes
is intercepted, and the ones that matter are virtualized by the Sentry. The milestone
binary is a glibc-static `hello world` — which, as we discovered, is anything but
trivial.

---

## 1. What the milestone actually required

`strace` on the static fixture shows what "just print hello" means to glibc:

```text
brk(NULL) = ...            ×5   heap setup for stdio
arch_prctl(ARCH_SET_FS)         TLS installation
set_tid_address / set_robust_list / rseq / prlimit64 / getrandom
readlink("/proc/self/exe")      program_invocation_name probe (failure tolerated)
mprotect(0x4a0000, 16384, R)    RELRO hardening of its own image
newfstatat(1, "", AT_EMPTY_PATH)  stdio checking stdout's type for buffering
write(1, "hello from sandbox\n")
exit_group(42)
```

So the "minimal" syscall set is: `write`, `writev`, `brk`, `mmap`, `munmap`,
`mprotect`, `fstat`, `newfstatat`, `exit`, `exit_group`, `arch_prctl`,
`set_tid_address`, `set_robust_list`, `rseq`, plus transparent handling of identity
and time/random queries. Everything else is refused with `ENOSYS` — which is also
how we discovered this list: run, read the trace, implement, repeat.

## 2. The architecture that emerged

```text
parent (CLI, UNFILTERED)                child (sandbox)
------------------------                ------------------------
read ELF, compute LoadPlan
socketpair() ─────────┐
fork() ──────────────►│ close(parent end)
                      │ load: map segments → copy → per-segment mprotect
                      │       pre-map brk arena + mmap arena + stack
                      │       build argv/envp/auxv on the new stack
                      │ install TRAP-ALL filter (allow: sendmsg, close)
recvmsg ◄─────────────│ sendmsg(notify fd)        ← SCM_RIGHTS handoff
Kernel::new(plan)     │ close(notify fd, socket)
worker pool           │ jump_to_entry()            ← never returns
  poll+RECV ─────────►│ program runs; every syscall traps
  dispatch → respond  │
```

Three decisions deserve explanation.

### 2.1 Why the child installs the filter (not the parent)

In Stage 0 the parent installed the filter and had to live under it — no `getpid`,
a carefully restricted syscall diet. That discipline doesn't scale to a supervisor
that must read files, allocate, and print. So in Stage 1 the *child* installs the
filter after loading the program, and hands the notification fd to the parent over
a Unix socket (`SCM_RIGHTS`). The parent stays unfiltered.

The price: the child's filter needs a two-entry allow-list — `sendmsg` (the handoff
itself) and `close` (dropping its fd copies). Every allow-list entry is a hole in
the sandbox, so the list is a named constant (`SANDBOX_ALLOWLIST`) with the reason
documented; a later stage will restructure the handshake to shrink it.

### 2.2 Why memory syscalls use pre-mapped arenas

seccomp-notify can answer a syscall or let it execute — it **cannot inject a new
syscall into the child**, so the supervisor cannot `mmap` in the child's address
space. The way out: the child pre-maps two large anonymous arenas *before* the
filter goes on (a 64 MiB brk arena after the program image, a 256 MiB mmap arena at
a fixed address). Because the pages already exist, the sentry can satisfy
`brk`/`mmap` purely in software — decide *which* range the sandbox gets, update its
free list, return the address. The child can use the memory immediately.

This is a first sketch of gVisor's `pkg/sentry/mm`: the Sentry *owns* the sandbox's
address space and hands out pieces of it. Ours "owns" by pre-mapping; gVisor owns
by construction (in KVM mode the application address space is entirely the Sentry's
creation).

### 2.3 The three response strategies

Every dispatch arm picks one of three strategies, and choosing is the core design
act of a user-space kernel:

| Strategy | Used for | Why |
|---|---|---|
| **Virtualize** | `write`, `writev`, `fstat`, `newfstatat`, `brk`, `mmap`, `munmap`, `mprotect` | The supervisor can perform the semantics itself (its own fds, its own free list). The host kernel never sees the syscall. |
| **CONTINUE** | `arch_prctl`, `exit_group`, `set_tid_address`, `set_robust_list`, `rseq`, identity/time queries | The effect is bound to the calling thread (`fs_base`, thread bookkeeping, exiting) — impossible to perform remotely, so the real syscall runs in the child. Documented divergence from gVisor, which avoids most of these by owning the address space. |
| **Refuse (ENOSYS)** | everything else | Unimplemented surface fails loudly and traceably instead of leaking to the host. |

## 3. Concepts learned

### 3.1 ELF loading is a contract, not a copy

An ELF executable is a set of claims: "bytes at `p_offset` must appear at
`p_vaddr`, `p_memsz - p_filesz` bytes must be zero, these permissions apply, start
executing at `e_entry`." The loader honors them with one page-aligned span mapping,
per-segment copies, and per-segment `mprotect`. `MAP_FIXED_NOREPLACE` makes layout
collisions fail loudly instead of silently replacing our own mappings.

### 3.2 The initial stack is an ABI

A process starts with `argc`, `argv[]`, `envp[]`, and the auxiliary vector laid out
on its stack, 16-byte aligned at `argc`. glibc's `_start` parses exactly this. The
auxv is the kernel→program side channel: `AT_PHDR`/`AT_PHNUM` (where the program
headers are), `AT_ENTRY`, `AT_PAGESZ`, and critically `AT_RANDOM` — 16 bytes of
entropy that seed glibc's stack canary. We omit `AT_SYSINFO_EHDR` (no vDSO), which
is why `clock_gettime` arrives as a real syscall we must answer. `AT_HWCAP=0`
forces glibc's ifunc resolver onto generic code paths — always correct.

### 3.3 The x86_64 ABI strikes again: narrow arguments

The `mmap` fd argument is a C `int`, and glibc passes `-1` **zero-extended**
(`0x00000000ffffffff`) from some call sites. Decoding it as `i64` and comparing to
`-1` fails; the kernel only reads the low 32 bits, and so must we. Rule: decode
every syscall argument at its C type's width.

### 3.4 `SECCOMP_IOCTL_NOTIF_RECV` blocks — design for it

The worker pool's first version assumed `O_NONBLOCK` makes `RECV` return `EAGAIN`
on an empty queue. On our 5.15 kernel it does not: workers raced past `poll` into a
blocking `RECV` and deadlocked the shutdown path (found via `gdb -p` on the hung
supervisor — all workers parked in `ioctl`). The race-free discipline that works on
any kernel: **serialize poll+dequeue behind one mutex** (poll readable under the
lock ⟹ a notification is queued and nobody else can take it), and run dispatch +
respond outside the lock so workers still parallelize the expensive part.

### 3.5 Testing parallel sandboxes has its own race

Two tests compiling fixtures to the same output path (and one exec'ing it while the
other rewrote it) failed nondeterministically. Fixture builds now use unique output
paths. Boring, but exactly the kind of flake that erodes trust in a test suite.

## 4. What was built

| Component | File | Role |
|---|---|---|
| ABI crate | `crates/avisor-abi/src/{lib,syscall,errno,elf}.rs` | Syscall numbers, errno, ELF64 parser, auxv — pure safe code, unit-tested |
| Filter | `sentry/src/seccomp.rs` | `FilterPolicy::{TrapOnly, TrapAllExcept}`, `Response::Continue` |
| Loader | `sentry/src/loader.rs` | `plan()` (pure) + `load()` (child-side mapping) + `jump_to_entry()` (asm) |
| Toy mm | `sentry/src/mem.rs` | `Arena` (first-fit free list, coalescing), `BrkTracker` (kernel brk contract) |
| Dispatch | `sentry/src/handlers.rs` | Explicit `match` table + Stage 1 handlers + fd policy |
| Supervisor | `sentry/src/supervisor.rs` | Spawn sequence, SCM_RIGHTS handoff, worker pool, Stage 0 demo |
| Child memory | `sentry/src/child_mem.rs` | `process_vm_readv/writev` wrappers with EFAULT mapping |
| Tests | `tests/syscalls.rs`, `tests/programs/{hello,mem}.c` | Sandbox-vs-native comparison, toy-allocator exercise, loader rejection |

## 5. How to run and verify

```sh
# Build and test everything (10 tests: 6 unit + 4 integration)
cargo build --workspace && cargo test --workspace

# The milestone, by hand
cc -static -O2 -o /tmp/hello tests/programs/hello.c
cargo run -- run /tmp/hello ; echo "exit=$?"     # prints, exit=42

# Watch every intercepted syscall
RUST_LOG=trace cargo run -- run /tmp/hello

# Compare against native execution
strace -f /tmp/hello

# Stage 0 regression: the `demo-getpid` command was retired after Stage 21
# (see git history).
```

The integration suite asserts the sandbox's stdout and exit code are **identical to
native execution** — comparison against ground truth, not against our assumptions.

## 6. Known limitations (full list in `docs/syscalls.md`)

- Static binaries only; `PT_INTERP` is rejected with a clear error.
- Sandbox fds are limited to inherited stdio (0–2) by identity mapping; the real
  virtual fd table is Stage 2.
- `mmap` is anonymous-only, no `PROT_EXEC` (W^X policy); arenas never return
  memory to the kernel.
- The `sendmsg`/`close` allow-list is a deliberate hole pending a better handshake.
- `clone`/`fork` are refused, so no multi-process programs yet (Stage 4).

## 7. Self-check questions

1. Why can't the supervisor satisfy the child's `mmap` by calling `mmap` itself?
   What trick makes software-only `mmap` virtualization possible anyway?
2. Why does the filter allow `sendmsg` and `close`, and what attack would a
   sandboxed program mount if it kept the notification fd?
3. `arch_prctl(ARCH_SET_FS)` cannot be virtualized by the supervisor. Why not, and
   what does gVisor do differently that lets it virtualize everything?
4. What goes wrong if you decode the `mmap` fd argument as a 64-bit value?
5. Why is `poll` + blocking `RECV` without a lock racy in a worker pool, and why
   does holding a mutex across both fix it on any kernel?
6. Which auxv entry would break glibc's stack protector if omitted, and why?

## 8. What Stage 2 builds on this

Stage 2 virtualizes the file system: a Gofer process serving 9P2000.L over a Unix
socket, a real virtual fd table in the Sentry (retiring the fd-identity
assumption), path resolution with sandbox-root confinement, and the `openat` /
`read` / `getdents64` family — so `cat` and `ls` run against a rootfs without the
Sentry ever opening a host file. Reading first: the 9P2000.L protocol, `man 2
openat`, and gVisor's `pkg/sentry/fsimpl/gofer`.
