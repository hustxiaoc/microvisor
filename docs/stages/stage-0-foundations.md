# Stage 0 — Foundations: How Syscalls and Sandboxing Work

> **Status:** ✅ complete (milestone passed 2026-12-01)
> **Commit:** [`f66b1fa` — Initial commit: project setup + Stage 0 (seccomp-notify supervision)](https://github.com/provon/avisor/commit/f66b1fa0a57894ec49fdc2fde9cca911a1d680fe)
> **Plan reference:** [`docs/LEARNING_PLAN.md` → Stage 0](../LEARNING_PLAN.md)

This document is the learning record of Stage 0. It explains every concept the stage
was designed to teach, walks through what was built, and shows how to reproduce and
verify the milestone yourself.

---

## 1. What Stage 0 set out to do

Before building a user-space kernel, we needed to prove three things by hand:

1. We can **make** a syscall without libc — because to intercept syscalls we must
   understand exactly what a syscall *is* at the ABI level.
2. We can **intercept** a syscall from another process using `seccomp` +
   `SECCOMP_RET_USER_NOTIF` — the mechanism the whole project is built on.
3. We can **answer** an intercepted syscall with a value of our choosing — the
   foundational act of a user-space kernel: *the supervisor, not the kernel, decides
   what the sandboxed program observes.*

**Milestone (passed):** a child process's `getpid()` returned `4242424`, a value above
the kernel's `pid_max` ceiling (2²² = 4194304) that the kernel never chose, injected by
the supervisor through a `seccomp-notify` response. The child's real pid, observed via
the unfiltered `gettid`, was different.

---

## 2. Concepts learned

### 2.1 The x86_64 syscall ABI

A syscall is a controlled transition from ring 3 (user) to ring 0 (kernel) via the
`syscall` instruction. The ABI (`man 2 syscall`) is:

| What | Where |
|---|---|
| Syscall number | `rax` |
| Arguments 1–6 | `rdi, rsi, rdx, r10, r8, r9` |
| Return value | `rax` |
| Clobbered | `rcx` (the instruction stores the return address there), `r11` (saved flags) |

Two details that bite everyone once:

- **Argument 4 goes in `r10`, not `rcx`.** The `syscall` instruction itself needs
  `rcx` to save the instruction pointer, so the kernel ABI moved the fourth argument.
  This is the one place the syscall ABI differs from the C calling convention.
- **Errors are negative return values.** The kernel returns a value in `[-4095, -1]`
  to mean "failed with errno `-value`". There is no separate error flag; libc's
  wrappers decode this range and set `errno` for you. When you make raw syscalls, you
  decode it yourself (`examples/raw_syscalls.rs::decode`).

`examples/raw_syscalls.rs` demonstrates all of this with a hand-rolled `syscall6()`
inline-asm helper: a raw `write(2)`, a raw `getpid`, a deliberately bogus syscall
number returning `-ENOSYS` (38), and a raw `exit(2)` with code 42.

### 2.2 seccomp and classic BPF

`seccomp(2)` lets a process install a **classic BPF program** that the kernel runs on
every syscall the process (and its descendants) makes. The program reads
`struct seccomp_data` — syscall number, architecture tag, instruction pointer, six
argument words — and returns an action: `ALLOW`, `KILL_PROCESS`, `ERRNO`, `TRACE`,
`USER_NOTIF`, …

Our filter (`src/seccomp.rs::build_filter_program`) is seven BPF instructions:

```text
if seccomp_data.arch != AUDIT_ARCH_X86_64: return KILL_PROCESS
if seccomp_data.nr == __NR_getpid:         return USER_NOTIF
otherwise:                                 return ALLOW
```

Why the architecture check matters: syscall numbers are per-architecture. nr 39 is
`getpid` on x86_64 but `mkdir` on i386. A filter that compared numbers without
checking `arch` could allow or trap the *wrong* syscall. Fail closed (`KILL_PROCESS`)
on any unexpected architecture.

### 2.3 The user-notification channel (`SECCOMP_RET_USER_NOTIF`)

Since kernel 5.0, a filter can be installed with `SECCOMP_FILTER_FLAG_NEW_LISTENER`,
which makes `seccomp()` return a **notification fd**. When a filtered task makes a
trapped syscall:

1. The kernel *blocks the task inside the syscall* and queues a `struct seccomp_notif`
   to the listener fd.
2. The supervisor dequeues it with `ioctl(fd, SECCOMP_IOCTL_NOTIF_RECV, &notif)`.
   The notification carries a unique `id`, the caller's `pid`, and the full
   `seccomp_data` (number + arguments).
3. The supervisor answers with `ioctl(fd, SECCOMP_IOCTL_NOTIF_SEND, &resp)`, choosing
   one of three outcomes:
   - `error = 0, flags = 0` → the syscall is **skipped** and returns `resp.val`
     (this is how we injected the fake pid);
   - `error = -errno` → the syscall **fails** with that errno;
   - `flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE` (kernel ≥ 5.9) → the syscall
     **executes for real**. (Not used in Stage 0; added when a later stage needs it.)
4. Because the task may die between RECV and SEND, the supervisor can check liveness
   with `SECCOMP_IOCTL_NOTIF_ID_VALID`; a dead task makes SEND fail with `ENOENT`.

This is the mechanism gVisor-like sandboxes in Rust (e.g. Syd) are built on, and our
chosen alternative to gVisor's ptrace/KVM platforms: no tracer context switch per
syscall, no privileges required, and multi-threaded sandboxes work naturally.

### 2.4 Filter inheritance and the supervisor/sandbox topology

Two kernel rules make the whole design work:

- Seccomp filters are **inherited across `fork(2)`** and **preserved across
  `execve(2)`**.
- `PR_SET_NO_NEW_PRIVS` is required before an unprivileged process may install a
  filter (it promises that `execve` can never grant it new privileges via setuid).

So the topology is: the **parent installs the filter on itself, then forks**. The
child — and every descendant, even after `execve` — is born supervised. The parent
keeps the notification fd and becomes the supervisor.

Two corollaries, both enforced in our code:

- **The supervisor must never call the syscalls it traps.** The parent is under its
  own filter; if it called `getpid`, it would block waiting for a supervisor that is
  itself — a deadlock. The parent path sticks to `poll`/`ioctl`/`waitpid`/`write`/
  `_exit`. gVisor's Sentry practices the same self-restriction: its self-installed
  seccomp rules forbid it from making the very syscalls it virtualizes.
- **The child must close its copy of the notification fd.** A sandboxed process
  holding the listener fd could read — and answer — its *own* trapped syscalls,
  defeating supervision completely. Capability removal beats permission checking;
  this is the first of many places that gVisor lesson appears.

### 2.5 Reaping and the lifecycle problem

A subtlety: the kernel fails `RECV` with `ENOSYS` only once *every* task under the
filter is gone — and the supervisor is under the filter, so that never happens while
it lives. Stage 0 therefore uses a bounded `poll(2)` (100 ms) interleaved with a
non-blocking `waitpid(WNOHANG)` to notice child exit. Stage 4 replaces this with
proper pidfd-based process-tree tracking.

---

## 3. What was built

| File | Role |
|---|---|
| `examples/raw_syscalls.rs` | Exercise 1: drive the syscall ABI via inline asm, no libc wrappers |
| `src/seccomp.rs` | Hand-transcribed kernel ABI constants, classic-BPF filter builder, `seccomp()` installation, `RECV`/`SEND`/`ID_VALID` wrappers |
| `src/supervisor.rs` | The notification loop: poll + reap + dispatch; `getpid` policies (`Fake` / `Transparent`) |
| `src/main.rs` | `avisor` CLI: `demo-getpid` (milestone) and `run -- <cmd>` (skeleton) |
| `docs/syscalls.md` | Compatibility matrix; records the known gaps carried to later stages |

Every constant (`SECCOMP_RET_USER_NOTIF`, `AUDIT_ARCH_X86_64`, the BPF opcodes, the
`_IOWR`-encoded ioctl request numbers) is defined by hand from the kernel headers
rather than imported, because transcribing the ABI is part of the exercise. The ioctl
numbers are computed from `size_of::<T>()` of our own `#[repr(C)]` structs, so a
layout mistake changes the request number and fails loudly instead of corrupting
memory.

## 4. End-to-end walkthrough of the milestone

`cargo run -- demo-getpid` executes this sequence (the command was retired
after Stage 21; the walkthrough is preserved as written at the time):

1. **Parent** prints an intro, then calls
   `seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog)`
   after `prctl(PR_SET_NO_NEW_PRIVS, 1)`. It now holds the listener fd — and is
   itself subject to the filter.
2. **Parent** forks. The child inherits the filter (its `getpid` will trap) and the
   fd (which it immediately closes, for the reason in §2.4).
3. **Child** calls `gettid` (not trapped → real pid), then `getpid` via a direct
   `syscall(2)`. The kernel blocks the child and queues a notification.
4. **Parent** (in `Supervisor::run`) wakes from `poll`, dequeues the notification,
   logs it, checks `ID_VALID`, and replies `ReturnValue(4242424)`.
5. **Child** wakes with `rax = 4242424`, prints both pids via raw `write`, `_exit(0)`.
6. **Parent** reaps the child, prints the milestone verdict.

Actual output:

```text
supervisor: filter installed, child pid 2258258 spawned
supervisor: trapped getpid from pid 2258258 (notification id 10095842720470812324), injecting 4242424
child:      gettid() = 2258258 (not filtered: real kernel value)
child:      getpid() = 4242424 (filtered: value injected by supervisor)
```

## 5. How to run and verify

```sh
# Exercise 1: the raw syscall ABI (exits with code 42 on purpose)
cargo run --example raw_syscalls ; echo "exit code: $?"

# The milestone: faked getpid
cargo run -- demo-getpid

# The run skeleton: transparent supervision, exit-code propagation
cargo run -- run -- /bin/echo hello
cargo run -- run -- /bin/sh -c 'echo "shell thinks its pid is $$"'   # $$ == injected real pid
cargo run -- run -- /bin/false ; echo "exit=$?"                       # exit=1
cargo run -- run -- /bin/nonexistent ; echo "exit=$?"                 # exit=127
```

`sh -c 'echo $$'` is the most instructive: the shell's `$$` comes from `getpid`, and
it prints exactly the pid the supervisor injected transparently — proof that the
interception path can be behavior-preserving, not just behavior-changing.

Prerequisites: Linux ≥ 5.9 (developed on 5.15), x86_64, stable Rust (edition 2024).

## 6. Design decisions and divergences from gVisor

| Decision | gVisor | Avisor Stage 0 | Why |
|---|---|---|---|
| Interception mechanism | ptrace / KVM / systrap (`pkg/sentry/platform`) | `seccomp` + `USER_NOTIF` | Unprivileged, no per-syscall tracer context switch, natural multi-threading. The Stage 0 filter is also far narrower than gVisor's. |
| Syscall semantics | Full reimplementation in the Sentry | `getpid` answered with a constant or the real pid | Stage 0 proves the *channel*; real implementations arrive stage by stage. |
| Process model | Sentry spawns and tracks the whole sandbox tree | Parent supervises one direct child | pidfd-based tree tracking is Stage 4 work. |
| Only dependency | — | `libc` | Everything else is hand-built so the ABI is visible. |

## 7. Known limitations carried forward

Recorded in [`docs/syscalls.md`](../syscalls.md) and repeated here:

- **x32 ABI leak:** the filter compares raw syscall numbers, so x32-ABI syscalls
  (bit 30 set) fall through to `ALLOW`. Must be masked when the filter grows a real
  dispatch table (Stage 1).
- **Grandchild lifetime:** if the direct child exits while a grandchild is blocked in
  a notification, the grandchild is released with `-ENOSYS`. Proper process-tree
  supervision is Stage 4.
- **The supervisor is not crash-safe:** if the supervisor dies, every trapped task
  fails. Acceptable for a learning project; gVisor's production stance is documented
  in its own hardening notes.

## 8. Self-check questions

If you can answer these, Stage 0's concepts are yours:

1. Why does the fourth syscall argument go in `r10` instead of `rcx`?
2. How do you distinguish a syscall's error return from a legitimate result when
   making raw syscalls?
3. Why must the filter check `seccomp_data.arch` before comparing syscall numbers?
4. Why does the supervisor deadlock if it calls `getpid` after installing its own
   filter — and what does this teach about designing the Sentry's self-restriction?
5. Why must the sandboxed child close its inherited copy of the notification fd?
6. Why doesn't `RECV` simply return an error when the sandboxed child exits, and how
   does Stage 0 work around it?

## 9. What Stage 1 builds on this

Stage 1 turns the single-syscall demo into a minimal kernel: a workspace crate split
(`avisor-abi`, `avisor-sentry`), an ELF loader that maps `PT_LOAD` segments
and builds the initial stack, a syscall dispatch table, and the first real handlers —
`exit`, `write`, `brk`, `mmap`, `arch_prctl` and friends — so that a static "hello
world" binary runs under supervision. Reading to do first: `man 5 elf`, `man 2 mmap`,
`man 2 brk`, and gVisor's `pkg/sentry/loader/`.
