# Stage 6 — Dynamic Loading and File-Backed Memory Maps

**Milestone:** dynamically linked glibc programs load their ELF interpreter
and shared libraries without exposing host file descriptors to the sandbox.
The integration suite covers both initial startup and virtual `execve(2)`;
real `/bin/echo` and `/usr/bin/python3.11 -c ...` smoke tests pass.

**History:** built on the
[Stage 5 consolidation baseline](stage-5-consolidation.md). The stage changes
are currently uncommitted, so a GitHub commit link must be added after the
user creates the stage commit. See the
[learning plan](../LEARNING_PLAN.md#stage-6--dynamic-loading-and-file-backed-memory-maps)
and [design note](../design/stage-6-dynamic-loading.md).

## Concepts learned

**`PT_INTERP` changes who receives control, not which program was
executed.** Linux maps both the executable and its interpreter, starts at the
interpreter entry, but reports the executable entry through `AT_ENTRY`.
`AT_BASE` reports the interpreter's load bias. Supplying the interpreter entry
without those auxiliary-vector values is insufficient because `ld.so` uses
them to relocate itself and find the main program.

**A dynamic loader is primarily a file-mapping client.** Native `strace`
showed glibc's loader reserving one whole shared-object span, overlaying
read/execute/data segments with fixed file mappings, and adding an anonymous
BSS tail. Supporting `PT_INTERP` therefore required real file-backed
`mmap(2)` semantics, not merely removing the old rejection.

**Seccomp notification cannot inject a mapping.** A notification response can
return a value or continue the original syscall, but the Sentry cannot invoke
`mmap(2)` in the child's address space. Continuing would also be wrong because
the virtual fd has no host-kernel counterpart. Reusing the Stage 4 reserved
signal trampoline provides a controlled child-side execution point while all
file bytes still travel through the Gofer.

**A short 9P read is not necessarily EOF.** The negotiated 9P message size
limited each reply to roughly 64 KiB. The first implementation stopped after a
short reply and copied only the first 65,472 bytes of large libc segments.
`ld.so` then reported invalid ELF version records. Repeating `Tread` until an
empty response fixed the corruption.

**Signal masks survive a non-returning handler.** The virtual exec trampoline
jumps to the new image rather than returning through `rt_sigreturn`. Without
`SA_NODEFER`, the kernel-added block for the reserved signal remained in the
task mask and prevented later file-mapping transactions after exec. The
serialized staging gate makes `SA_NODEFER` safe.

**Virtual unmap still needs remap semantics.** Stage 1 `munmap(2)` only
returned an arena range to the free list. After Stage 6 introduced read-only
file mappings, reusing such a range for anonymous writable memory inherited
the old host protection and caused Python to segfault. Every anonymous
allocation now rematerializes fresh zero pages with the requested protection.

## What was built

- **ELF parser:** validates and returns a NUL-terminated UTF-8 `PT_INTERP`
  path.
- **Combined load plan:** owns segment bytes from both the executable and
  interpreter, uses separate PIE biases, and publishes correct `AT_ENTRY` and
  `AT_BASE` values.
- **Startup path:** resolves the interpreter relative to `--root` before the
  sandbox fork and maps both ELF images before installing seccomp.
- **Exec path:** reads both images through 9P and stages both sets of segments
  through the existing in-process exec trampoline.
- **File `mmap(2)`:** eager Gofer snapshots, executable mappings, fixed
  overlays, anonymous BSS overlays, and repeated 9P reads for large files.
- **Anonymous rematerialization:** fresh zero pages and exact protections on
  every arena allocation.
- **Futex compatibility:** explicit native continuation for real sandbox
  tasks, required by dynamically linked glibc startup.
- **Tests:** dynamically linked hello-world startup and static-to-dynamic
  `execve(2)`, both compared with native execution.

## End to end

For `microvisor run /bin/echo hello`:

1. The launcher parses `/bin/echo` and reads its `PT_INTERP`,
   `/lib64/ld-linux-x86-64.so.2`, relative to the sandbox root.
2. The child maps the executable at the main PIE bias and `ld.so` at the
   interpreter bias, builds an auxiliary vector with the two distinct entry
   values, installs seccomp, and jumps to `ld.so`.
3. `ld.so` opens `/etc/ld.so.cache` and `libc.so.6`; every open and read goes
   through the virtual fd table and Gofer.
4. Each file-backed `mmap(2)` reserves an arena range. The Sentry reads the
   requested interval through 9P and publishes a mapping transaction.
5. The reserved signal trampoline creates anonymous pages at that range,
   copies the snapshot, applies the requested protection, patches the saved
   syscall result, and returns through `rt_sigreturn`.
6. `ld.so` relocates the executable and libc, installs TLS with the real
   `arch_prctl(2)`, and enters the executable's original `AT_ENTRY`.
7. The program writes normally under syscall supervision and exits.

## Run and verify

```sh
cargo build --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Real dynamically linked distro programs:
./target/debug/microvisor run /bin/echo dynamic-ok
./target/debug/microvisor run /usr/bin/python3.11 -c \
    'print("python dynamic ok")'

# Trace the mapping sequence:
RUST_LOG=trace ./target/debug/microvisor run /bin/echo traced

# Native comparison:
strace -f -e trace=openat,mmap,mprotect,munmap /bin/echo traced
```

The integration test `dynamic_hello_loads_interpreter_and_libc` compares
initial dynamic startup with native execution.
`dynamic_exec_loads_interpreter_and_libc` performs a virtual exec from the
static Stage 4 fixture into a dynamic image and compares output and exit code
with native execution.

## Known limitations and divergences from gVisor

- File mappings are eager snapshots, not a coherent demand-paged page cache.
- Writable `MAP_SHARED` is rejected with `EACCES`; dirty-page writeback is not
  implemented.
- Mapping capacity is bounded by the 256 MiB mmap arena and the 128 MiB
  staging region; one individual staged mapping must fit in staging.
- Fixed executable and interpreter biases provide determinism but no ASLR.
- Startup interpreter reads are launcher operations. Virtual `execve(2)`
  interpreter reads go through the Gofer.
- The trusted signal trampoline remains mapped in the child and is a
  learning-oriented mechanism, not gVisor's hardened memory manager.
- There is no vDSO, lazy page faulting, shared physical page cache, or
  file-change coherence.

These boundaries are documented in
[`docs/design/stage-6-dynamic-loading.md`](../design/stage-6-dynamic-loading.md).
