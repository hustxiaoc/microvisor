# Stage 2 — File System Virtualization

> **Status:** ✅ complete (milestone passed 2026-12-01)
> **Commit:** [`32b3421` — Stage 2: file-system virtualization — Gofer + 9P2000.L + virtual fd table](https://github.com/hustxiaoc/microvisor/commit/32b342162369288b333c60b7ab24964a11c49ab0)
> **Plan reference:** [`docs/LEARNING_PLAN.md` → Stage 2](../LEARNING_PLAN.md)
> **Prerequisite reading:** [`stage-1-minimal-kernel.md`](stage-1-minimal-kernel.md)

Stage 2 gives the sandbox a file system — without the Sentry ever opening a host
file. A separate **Gofer** process serves a 9P2000.L subset over a Unix socket; the
Sentry translates file syscalls into 9P messages; a virtual fd table and virtual
path resolution give the sandbox real Linux semantics against a confined root.

---

## 1. The one idea that matters: remove capability, don't add checks

gVisor's deepest lesson is architectural: a security check can be bypassed, but a
*missing capability* cannot be used. Stage 2 applies it three times:

1. **The Sentry cannot open host files.** It holds no root fd and performs no file
   I/O; it can only ask the Gofer, in 9P, for paths under the root.
2. **The Gofer cannot escape the root.** Every path is resolved with
   `openat2(root_fd, path, { resolve: RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS })` —
   the kernel's container-grade confinement: absolute symlinks re-root, `..` pins
   at the root, magic links (`/proc/self/fd/…`) are refused.
3. **The sandbox cannot reach the Gofer.** The child closes its inherited copy of
   the 9P socket before jumping; otherwise it could speak 9P directly and bypass
   every Sentry check. (Found by asking "what fds does the child inherit?" — the
   answer to that question is always a security review.)

The strace proof (milestone): the only open of a sandbox path is the Gofer's
confined `openat2`; the sandbox's own `openat` shows as `<unfinished ...>` —
intercepted by seccomp-notify, never executed.

## 2. Concepts learned

### 2.1 9P2000.L in one paragraph

9P is Plan 9's file protocol: requests `T<message>` and responses `R<message>`
framed as `[u32 size][u8 type][u16 tag][payload]`, with `Rlerror{errno}` as the
universal failure. Files are named by **fids** (integers bound to open files via
operations) and identified by **qids**. Reads and writes are *positioned*
(`pread`/`pwrite`-style), which is why `lseek` needs no protocol support — the
Sentry just tracks each fd's offset. Our subset (see `microvisor-abi::p9`):
`version`, `attach`, `lopen`, `read`, `write`, `clunk`, `getattr`, `readdir`,
`readlink`, `access`, `mkdir`, `unlinkat`. Documented simplifications: `Twalk` is
folded into path-carrying operations (the Sentry resolves virtual paths; the Gofer
confines in one `openat2`), and `stat`/`dirent` payloads are raw host structures —
already the child's ABI, so pass-through is both simpler and more faithful.

### 2.2 `openat2` and the confine-the-parent pattern

`RESOLVE_IN_ROOT` (0x10) is how container runtimes pin path resolution. For
operations with no resolution flags (`mkdirat`, `unlinkat`, `readlinkat`,
`faccessat`), the Gofer confines the *parent directory* (`openat2(O_PATH |
O_DIRECTORY)`), then operates on the basename — the capability-walking pattern
used by `cap-std`/`rustix`. `O_PATH` fds are the key tool: they name an object
without opening it for I/O, and work with `fstat`, `readlinkat(fd, "")`, and
`faccessat2(fd, "", mode, AT_EMPTY_PATH)`.

### 2.3 The fd table is a kernel object

A sandbox fd is now just an index into *our* table: `Stdio` (inherited identity),
`File`/`Dir` (a Gofer fid + path + offset), or `RealFd` (the child's two real
pre-jump fds). Allocation is lowest-free, like Linux. This retires Stage 1's
fd-identity assumption for everything except stdio, and it makes `close`
virtualizable: clunk the fid, drop the entry. The child's real fds are closed via
CONTINUE — registered from the handoff payload — which let the filter allow-list
shrink to exactly one entry (`sendmsg`).

### 2.4 getdents64 and resume cookies

Directory listing is `getdents64` records: `d_ino, d_off, d_reclen, d_type,
d_name[]`. The offset is an opaque *cookie*: each call resumes after the last
record returned. The Sentry stores the last `d_off` per fd and passes it to the
Gofer, which `lseek`s the directory fd to it before reading more. `lseek(dir, 0,
SEEK_SET)` is `rewinddir(3)`.

### 2.5 A wrong constant is a silent vulnerability

The escape test `cat /evil/passwd` (where `evil -> /etc`, an absolute symlink)
**passed the host's `/etc/passwd` back** during development. `strace` showed why:
`openat2(..., {resolve=RESOLVE_NO_MAGICLINKS}, ...)` — the constant written as
`RESOLVE_IN_ROOT` was `0x02` (`NO_MAGICLINKS`); the real `IN_ROOT` is `0x10`. The
code compiled, the happy path worked, and confinement was silently off. Lessons:
transcribe constants with their neighbors as cross-checks, let `strace` decode
flags for you, and *always* write the adversarial test — it was the only thing
standing between this bug and a false sense of security.

## 3. What was built

| Component | File | Role |
|---|---|---|
| 9P codec | `abi/src/p9.rs` | Framing + typed messages, pure safe code, roundtrip-tested |
| Gofer | `gofer/src/lib.rs` | The 9P server: confined opens, positioned I/O, stat/readdir passthrough, confine-the-parent mutations |
| 9P client | `sentry/src/p9client.rs` | Blocking transactions, fid allocation, host-errno passthrough |
| VFS sketch | `sentry/src/fs.rs` | `FsState`: fd table + cwd + `resolve_at` (unit-tested) |
| Handlers | `sentry/src/handlers.rs` | The Stage 2 syscall family; `fs` → `gofer` lock order |
| Supervisor | `sentry/src/supervisor.rs` | Gofer spawn, fd-number handoff, `RealFd` CONTINUE closes, Gofer shutdown/reap |
| Tests | `tests/syscalls.rs`, `cat.c`, `ls.c` | cat/ls against a rootfs; `..` and symlink escape tests; native comparison |

## 4. How to run and verify

```sh
cargo build --workspace && cargo test --workspace     # 21 tests

# Build a playground
mkdir -p /tmp/rootfs/etc /tmp/rootfs/bin
echo my-hostname > /tmp/rootfs/etc/hostname
cc -static -O2 -o /tmp/cat tests/programs/cat.c
cc -static -O2 -o /tmp/ls  tests/programs/ls.c

cargo run -- run --root /tmp/rootfs /tmp/cat /etc/hostname   # my-hostname
cargo run -- run --root /tmp/rootfs /tmp/ls /                # bin etc
RUST_LOG=trace cargo run -- run --root /tmp/rootfs /tmp/cat /etc/hostname

# Watch who really opens the file (only the Gofer, confined):
strace -f -e trace=openat2,openat cargo run -- run --root /tmp/rootfs /tmp/cat /etc/hostname
```

## 5. Known limitations (full list in `docs/syscalls.md`)

- Virtual `..` normalization happens before symlink expansion (`link/..`
  semantics differ from stock Linux; confinement unaffected).
- The Gofer process itself is not further sandboxed (unprivileged Microvisor
  cannot chroot; gVisor uses a privileged mount-namespace setup).
- File `mmap` is still `ENODEV`; `chdir`/`getcwd`/`dup`/`pipe` are `ENOSYS`
  until a fixture needs them.
- One 9P transaction at a time (the Gofer is single-threaded).

## 6. Self-check questions

1. Why is "the Sentry never opens host files" stronger than "the Sentry checks
   paths carefully before opening them"?
2. `RESOLVE_IN_ROOT` handles absolute symlinks and `..`. What does
   `RESOLVE_NO_MAGICLINKS` add, and why does it matter inside a sandbox?
3. Why does `lseek` need no 9P message? What does `lseek(fd, 0, SEEK_END)` need
   instead?
4. `close` moved out of the filter allow-list this stage. How do the child's two
   *real* fds still get closed, and why must they close for real?
5. Why does the sandbox child close the 9P socket before jumping — what exact
   attack does that prevent?
6. Explain the confine-the-parent pattern for `mkdirat`. Why can't `mkdirat`
   itself take resolution flags?

## 7. What Stage 3 builds on this

Stage 3 gives the sandbox a network stack: `smoltcp` embedded in the Sentry,
bridged to the host NIC through `AF_PACKET`, with `socket`/`bind`/`listen`/
`connect`/`sendto`/`recvfrom` mapped onto it and `poll` aggregation — so a TCP
client inside the sandbox completes a real HTTP request without its traffic ever
touching the Gofer. Reading first: `man 7 socket`, `man 7 packet`, the smoltcp
examples, and gVisor's `pkg/tcpip`.
