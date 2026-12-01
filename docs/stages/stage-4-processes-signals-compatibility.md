# Stage 4 — Processes, Signals, and Compatibility

**Milestone:** The fork-based `minish` pipeline produces the same redirected
bytes as native `sh`, and the sandbox epoll server echoes data to two
simultaneously open TCP connections.

**History:** The [Stage 4 implementation and tests](https://github.com/hustxiaoc/microvisor/commit/8328e2b0b6b7cd8bc7927b92ab6ab5de01d3d58e)
build on the [Stage 3 TAP and netstack baseline](https://github.com/hustxiaoc/microvisor/commit/c05546ae356d9b6ae50b13ec6a9509eac9d50927).
See the
[learning plan](../LEARNING_PLAN.md#stage-4--processes-signals-and-compatibility-readme-phase-4)
and [design boundaries](../design/stage-4-boundaries.md).

## From fork to a working pipeline

Linux performs `clone` and keeps the real parent/child relationship. The Sentry
snapshots the virtual resource table when it continues the syscall; on the
child's first notification it selects the snapshot using procfs parent
metadata. All descendants inherit the same seccomp listener. In contrast,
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
Use `RUST_LOG=trace` to inspect Microvisor's notification path instead.
