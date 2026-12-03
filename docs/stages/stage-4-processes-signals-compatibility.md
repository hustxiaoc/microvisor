# Stage 4 — Processes, Signals, and Compatibility

**Milestone:** The fork-based `minish` pipeline produces the same redirected
bytes as native `sh`, and the sandbox epoll server echoes data to two
simultaneously open TCP connections.

**History:** The [Stage 4 implementation and tests](https://github.com/provon/avisor/commit/8328e2b0b6b7cd8bc7927b92ab6ab5de01d3d58e)
build on the [Stage 3 TAP and netstack baseline](https://github.com/provon/avisor/commit/c05546ae356d9b6ae50b13ec6a9509eac9d50927).
See the
[learning plan](../LEARNING_PLAN.md#stage-4--processes-signals-and-compatibility-readme-phase-4)
and [design boundaries](../design/stage-4-boundaries.md).

## From fork to a working pipeline

Linux performs `clone` and keeps the real parent/child relationship. The Sentry
snapshots the virtual resource table before the host executes the syscall; on
the child's first notification it selects the snapshot using procfs parent
metadata. All descendants inherit the same seccomp listener. Stage 19 later
added namespace-local PID allocation and narrow clone/wait return translation.
In contrast,
[gVisor](https://github.com/google/gvisor/blob/master/pkg/sentry/syscalls/linux/sys_clone.go)
creates tasks in its own kernel model.

The shell forks the producer and consumer, duplicates the pipe ends onto stdout
and stdin, opens the output file via the Gofer, and duplicates it onto the
consumer's stdout. Separate reference-counted handles for each pipe endpoint
let unrelated descriptors close without causing premature EOF or `EPIPE`.
Gofer descriptions likewise keep both their fid and position until the last
copy is gone. Empty 9P success replies such as `Rclunk` are seven-byte frames:
rejecting them desynchronized the stream and made later opens and exec reads fail.

Exec reads the ELF from the Gofer, prepares segment mappings and a relocatable
stack, then publishes the payload and sends the reserved `SIGUSR2`. The
trampoline maps the image and arenas, copies and relocates the stack, releases
staging ownership, and jumps to the entry point. The Sentry continues only the
counted mapping syscalls while the exec is in progress. The sender cannot reuse
staging merely because the last mapping syscall arrived: the trampoline still
has to copy the stack.

## How delivery returns to the guest

The notification probe on Linux 5.15 showed that the pending handler executes
before the resumed userspace code and sees the injected syscall result
(`rax=424242`) in its native context. A separate memory probe successfully
read both a child and grandchild with `process_vm_readv` on this host.

The glibc `offsetof` probe reported `ucontext_t` offsets `mcontext=40` and
`sigmask=296`, with `sizeof(ucontext_t)=968` and `sizeof(siginfo_t)=128`.
Those libc sizes are not a native frame layout. On native x86-64, Linux
places one return word just before the ucontext. The trampoline uses the two
kernel-provided pointers, replaces only the siginfo record (sender PID at
byte 16), and jumps with `rsp` on the return word. A naked restorer issues
`rt_sigreturn` without moving the stack. The old code used an incompatible
frame layout: the handler address was actually reached, but returning from it
used the wrong stack slot.

## Pollable descriptors

Pipes, event counters, timers, pending signals, and smoltcp sockets expose
readiness to a common helper used by poll and epoll. Timer expirations accrue
when checked; signalfd consumes a matching pending bit and writes its own
record format (not the native signal-frame `siginfo_t`). The TAP smoke test
keeps the first TCP connection open while opening and using the second.

## Verify locally

```sh
cargo build --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --test syscalls stage4 -- --nocapture
```

The echo test uses a test-owned TAP device and skips without passwordless
`sudo` and `iproute2`. The sandbox itself runs without sudo on that path.
With static fixture binaries available, use `strace -f` on native runs:
trace `clone,wait4,exit_group` for `fork_wait`, `rt_sigaction,rt_sigprocmask,rt_sigpending,kill,rt_sigreturn`
for `sig_hand`, and `pipe2,dup2,execve,wait4` for the native shell pipeline.
Native traces confirm three distinct wait statuses and `ECHILD`, successful
self-`kill` and mask changes, and the same pipeline operations as the fixture.
Use `RUST_LOG=trace` to inspect Avisor's notification path instead.

### Run the demos manually with the CLI

The test harness compiles the fixtures in `tests/programs/` automatically;
for a manual run, build them yourself — binaries must be statically linked
(`cc -static`), because the loader rejects dynamically linked executables
until a later stage adds an interpreter:

```sh
cargo build
BIN=./target/debug/avisor

cc -static -O2 -o /tmp/fork_wait  tests/programs/fork_wait.c
cc -static -O2 -o /tmp/sig_hand   tests/programs/sig_hand.c
cc -static -O2 -o /tmp/exec_chain tests/programs/exec_chain.c
cc -static -O2 -o /tmp/second     tests/programs/second.c

# fork/clone + wait4, signal delivery via the trampoline, execve image replacement
$BIN run /tmp/fork_wait
$BIN run /tmp/sig_hand
$BIN run /tmp/exec_chain /tmp/second
```

The shell pipeline (fork + pipe + dup2 + execve together) needs a sandbox
root holding every program the script resolves through `PATH` — including
the shell itself, because the initial binary is resolved INSIDE `--root`
(container semantics, like runsc):

```sh
cc -static -O2 -o /tmp/minish tests/programs/minish.c
cc -static -O2 -o /tmp/cat    tests/programs/cat.c
cc -static -O2 -o /tmp/tr     tests/programs/tr.c

mkdir -p /tmp/mvroot/bin && echo hello > /tmp/mvroot/file
cp /tmp/minish /tmp/cat /tmp/tr /tmp/mvroot/bin/
./target/debug/avisor run --root /tmp/mvroot /bin/minish -c 'cat file | tr a-z A-Z > out'
cat /tmp/mvroot/out    # expect: HELLO
```

### Inspect a run

`RUST_LOG=avisor=trace` logs every intercepted syscall with its virtual
result, which is the fastest way to see the notification path in action:

```sh
RUST_LOG=avisor=trace ./target/debug/avisor run /tmp/fork_wait
```

Compare against `strace -f /tmp/fork_wait` on the native binary to spot
divergences in the virtualized behavior.

### Requirements for these demos

- Linux kernel 5.9+ (`SECCOMP_RET_USER_NOTIF`) on x86_64; Rust 1.75+.
- No privileges are needed for the process, signal, and pipeline demos.
- The epoll echo demo (`--net`) needs `CAP_NET_RAW` (e.g. `sudo`, or a
  one-time `setcap`) for the AF_PACKET backend; the `tap:` backend runs
  without privileges after root creates the persistent tap once.
