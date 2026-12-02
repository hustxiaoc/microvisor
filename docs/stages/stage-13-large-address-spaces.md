# Stage 13 — Large Address Spaces and JIT Permissions

**Milestone:** Node.js 24 initializes V8 and runs
`console.log("node-v8-ok")` under full syscall supervision.

## Concepts Learned

**Virtual address space is not physical memory.** V8 reserves large
`PROT_NONE|MAP_NORESERVE` regions and commits only small active subranges. A
256 MiB arena can therefore fail even when the host has abundant free RAM:
the missing resource is contiguous virtual-address capacity.

**JIT compatibility requires executable anonymous memory.** V8 reserves code
space, writes generated instructions, and changes page protections. Rejecting
`PROT_EXEC` in the arena was a Microvisor policy divergence, not a Linux
limitation.

**Loader and exec layouts must stay symmetric.** Enlarging the initial arena
was insufficient by itself; virtual `execve(2)` also remaps the arena and must
preserve `MAP_NORESERVE`.

**Inherited descriptors retain host open-description semantics.** `F_GETFL`
must include the access mode, not only mutable status bits. Since
`O_RDONLY == 0`, omitting `O_WRONLY` made libuv misclassify captured stdout as
a readable pipe.

## What Was Built

- Increased the private mmap arena from 256 MiB to a sparse 4 GiB mapping.
- Added `MAP_NORESERVE` to initial-load and virtual-exec arena mappings.
- Allowed anonymous executable mappings and continued arena `mprotect(2)` to
  the sandbox task.
- Added `large_mmap.c`, which reserves 512 MiB and transitions one page to
  RWX without executing generated code.
- Added an optional host-Node smoke test enabled explicitly through
  `MICROVISOR_NODE`, so the normal suite does not depend on an installed Node
  version or contend with unrelated integration tests.
- Added `FIONBIO` for identity stdio and virtual pipes so Node can initialize
  captured pipe-backed stdout.
- Preserved host `F_GETFL`/`F_SETFL` semantics for inherited descriptors and
  propagated their requested read/write masks through epoll.
- Added `epoll_stdout.c`, which checks that captured stdout reports
  `O_WRONLY`, becomes writable through epoll, and emits bytes.

## Root Cause Walkthrough

The failing Node.js 24 run ended with:

```text
Fatal process out of memory: SegmentedTable::InitializeTable
```

Microvisor tracing showed the decisive syscall:

```text
mmap(NULL, 0x1000f000, PROT_NONE,
     MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE, -1, 0)
```

The original 256 MiB arena already contained loader and runtime mappings, so
the first-fit allocator returned `ENOMEM`. Native `strace` also showed V8
reserving a 512 MiB code range and applying executable permissions. The fix
therefore addresses both capacity and JIT permissions rather than masking the
first allocation failure.

The integration harness then exposed a second boundary hidden by direct shell
redirection: Node calls `FIONBIO` on pipe-backed stdout. Microvisor returned
`ENOTTY`; native Linux succeeds. Continuing the request for identity stdio and
updating virtual pipe flags fixed initialization, but Node still exited with
empty captured output.

Native `strace` showed a direct `write(1, ...)`, while Microvisor showed none.
The remaining cause was `fcntl(F_GETFL)`: the virtual fd table returned `0`,
which means `O_RDONLY`, instead of the host pipe's `O_WRONLY`. libuv therefore
classified stdout incorrectly and never queued the write. Reading and
updating flags on the represented host open description restores Linux
semantics. Host-backed epoll readiness also now carries the registered
`POLLIN`/`POLLOUT` mask rather than hard-coding `POLLIN`.

## Run and Verify

```sh
cargo test --test syscalls large_sparse_mmap_and_jit_protection_work -- --nocapture
cargo test --test syscalls stage13_epoll_reports_pipe_backed_stdout_writable -- --nocapture
MICROVISOR_NODE="$HOME/.nvm/versions/node/v24.13.0/bin/node" \
  cargo test --test syscalls stage13_node_v8_initializes -- --nocapture
cargo test --workspace
cargo build --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Direct smoke test:

```sh
./target/debug/microvisor run \
  "$HOME/.nvm/versions/node/v24.13.0/bin/node" \
  -e 'console.log("node-ok")'
```

## Known Limitations

- The private arena remains a fixed 4 GiB range rather than a general VMA
  manager.
- Simultaneous writable and executable permissions are accepted for
  compatibility; no hardened W^X transition policy is enforced.
- `io_uring` remains out of scope; Node receives `ENOSYS` and falls back.
- The Node regression is optional because CI hosts may not install Node.

**History:** [Stage 13 implementation](https://github.com/hustxiaoc/microvisor/commit/2d2e5a7).
