# AGENTS.md — Working Constraints for Avisor

This file defines the rules every agent (human or AI) must follow when working in this
repository. Read it before making any change. If you change anything this file documents,
update this file to match.

## Project Mission

Avisor is a **learning-oriented, from-scratch reimplementation of gVisor's core ideas
in Rust**: a user-space kernel that intercepts Linux syscalls, virtualizes the resources
they touch, and exposes only a narrow surface to the host kernel. The end goal is to run
most of gVisor's common functionality (unmodified x86_64 Linux binaries: shell scripts,
file I/O, network clients, multi-process programs).

The name reads both ways: **a**pp **visor** (a user-space kernel supervising
applications) and **agent** **visor** (a sandbox that agent workloads can run under).
The project was formerly named *microvisor*.

The project is a **vehicle for learning**. Every implementation step doubles as a study
exercise, so clarity and explanation outrank cleverness and performance.

See `docs/LEARNING_PLAN.md` for the multi-stage plan that governs what gets built and when.

## Language

- **All project artifacts are written in English**: code, comments, documentation,
  commit messages, design notes, and agent responses.
- When the user writes in another language, still produce project files in English.

## Code Commenting Rules (Mandatory)

Generated code **must carry detailed comments**. This is a hard requirement, not a style
preference:

1. **Every module** starts with a `//!` doc comment explaining:
   - What the module implements and which syscall/resource it virtualizes.
   - The corresponding gVisor subsystem it mirrors (with a link to the gVisor source).
   - Any design divergence from gVisor and the reason for it.
2. **Every public type, function, and constant** gets a `///` doc comment covering its
   contract: inputs, outputs, error conditions, and which Linux syscall semantics
   (per `man 2`) it emulates.
3. **Non-obvious logic** gets inline `//` comments explaining the *why*, not the *what* —
   e.g. why a specific errno is returned, why a memory region is aligned a certain way,
   why a seccomp filter rule exists.
4. **Unsafe code** must be commented with a `// SAFETY:` block stating every invariant
   the caller relies on.
5. Comments should link back to `man 2` pages or gVisor source files where relevant.

## Architecture Constraints

- **Sentry / Gofer separation is inviolable.** The Sentry (syscall dispatcher) must never
  perform file I/O against the host directly; all file operations go through the Gofer
  via 9P2000.L over a Unix socket. **One documented exception:** terminals. The stdio
  identity rule (fds 0–2 are the supervisor's own fds) and `/dev/tty` (opened by the
  supervisor, `FdEntry::Tty`) are serviced by the Sentry — reads/writes on identity fds
  are CONTINUE'd so the guest's terminal semantics (SIGTTIN, raw mode) stay real, and
  terminal ioctls on non-identity fds are performed by the supervisor on the host fd.
  Files always go through the Gofer; terminals never do.
- **Syscall interception uses `seccomp` + `SECCOMP_RET_USER_NOTIF`**, not `ptrace`, except
  where an edge case demonstrably requires it.
- **The Sentry services syscalls on one tokio multi-thread runtime** (Stage 21; worker
  threads sized to the CPU count, the runtime built explicitly after the supervisor's
  forks — no `#[tokio::main]`). The Gofer stays synchronous and single-threaded: no async
  in `avisor-gofer`. Never hold a `std::sync::Mutex` guard across `.await`; only the 9P
  client mutex is a `tokio::sync::Mutex`. This supersedes the earlier "no async runtime"
  rule by explicit user decision — see `docs/design/stage-21-async-runtime.md`.
- **Network stack is `smoltcp`** bridged through `AF_PACKET`; do not write a TCP/IP stack
  from scratch and do not proxy network traffic through the Gofer.
- **HTTPS egress mediation lives in the `avisor-egress` gateway process** (Stage 26): a
  supervisor-forked companion that terminates guest TLS, injects credentials, and holds
  all secrets (CA private key, upstream tokens). The Sentry never terminates TLS and
  never reads gateway secret files; it only enforces the default-deny egress policy at
  the syscall boundary. The gateway is synchronous blocking I/O like the Gofer, and it
  is not the Gofer — no file operations, no 9P.
- Target platform: **Linux x86_64, kernel 5.9+**. aarch64 is a stretch goal only.

## Learning-First Workflow Rules

1. **Work stage by stage.** Do not jump ahead to later stages of
   `docs/LEARNING_PLAN.md` before the current stage's milestone passes. Small, verified
   increments beat large speculative ones.
2. **Explain before implementing.** When introducing a new subsystem, first present a
   short explanation of the underlying concept (how the kernel does it natively, how
   gVisor virtualizes it, how we will virtualize it) so the user learns the *why*.
3. **One syscall family at a time.** Each new syscall lands with:
   - its handler in the Sentry,
   - a per-syscall integration test under `tests/syscalls/`,
   - an entry in `docs/syscalls.md` (compatibility matrix).
4. **Compare against native execution.** Validate behavior against `strace` of the real
   binary; note divergences in the test or design notes.
5. **Document deviations.** Whenever our behavior intentionally differs from native Linux
   or from gVisor, record it in `docs/design/` with the rationale.
6. **Stage completion requires a learning document.** When a stage's milestone passes,
   write a detailed learning document at `docs/stages/stage-<N>-<slug>.md` before
   starting the next stage. Each document must be in English and contain: the concepts
   learned, a walkthrough of what was built, an end-to-end explanation of how it works,
   how to run and verify it, known limitations and divergences from gVisor, and a link
   to the stage's commit(s) on GitHub. Link the document from the corresponding stage
   section in `docs/LEARNING_PLAN.md`.

## Code Quality Constraints

- Prefer **clarity over cleverness**: explicit dispatch tables, exhaustive `match` arms,
  no macro magic that hides control flow.
- `cargo build` and `cargo clippy` must pass with no warnings before any work is
  considered done.
- Add tests only under the existing `tests/` structure; do not create scaffolding,
  report, or summary files unless asked.
- Match the existing crate layout from the README (`avisor-abi`, `avisor-sentry`,
  `avisor-gofer`, `avisor-netstack`, `avisor-egress`, `avisor-cli`); keep each
  subsystem independently testable.
- Rust edition 2024, stable toolchain. No nightly features without documenting the reason
  in `AGENTS.md`.

## Out of Scope (Do Not Build)

- Not a hardened security boundary — no production-hardening work.
- No GPU/device passthrough, no `io_uring`, no `userfaultfd`, no nested virtualization.
- No performance optimization work unless it unblocks a milestone.

## Definition of Done (per change)

- [ ] Code compiles: `cargo build` clean.
- [ ] Lints pass: `cargo clippy` clean.
- [ ] New behavior covered by an integration test or verified against `strace` output.
- [ ] Comments meet the rules above.
- [ ] `docs/syscalls.md` / `docs/design/` updated if the change affects them.
- [ ] The stage milestone in `docs/LEARNING_PLAN.md` is updated if it was advanced.
- [ ] If a stage milestone was reached: `docs/stages/stage-<N>-<slug>.md` written and
      linked from `docs/LEARNING_PLAN.md`, including the stage's commit link(s).
