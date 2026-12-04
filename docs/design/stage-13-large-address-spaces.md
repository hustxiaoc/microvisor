# Stage 13 Large Address-Space Design

This note records the virtual-memory changes required by modern language
runtimes, first demonstrated by Node.js 24 and V8.

## Native Linux and gVisor

Linux treats `PROT_NONE|MAP_NORESERVE` mappings as virtual-address
reservations. A runtime can reserve hundreds of MiB or several GiB without
committing equivalent physical memory or swap, then use `mprotect(2)` to make
small subranges readable, writable, or executable as they become active.
V8 uses this for pointer-compression tables, heap cages, thread stacks, and
its JIT code range.

gVisor models a complete application address space in `pkg/sentry/mm`; it is
not limited to one small pre-mapped host range. Permission changes are applied
to virtual memory areas and then reflected by the platform implementation.

## Avisor Approach

Seccomp user notification still cannot create a mapping in another process,
so Avisor keeps the pre-mapped private arena introduced in Stage 1. Stage
13 increases that arena from 256 MiB to 4 GiB and maps it with
`MAP_NORESERVE`. The size represents address capacity, not committed memory.
Both initial load and virtual `execve(2)` use the sparse mapping flags.

The first-fit allocator remains unchanged. V8 can reserve and trim large
subranges with `mmap`/`munmap`, while ordinary mappings continue to reuse the
lowest available address.

## Executable Anonymous Memory

The earlier toy W^X rule rejected anonymous `PROT_EXEC` and blocked
`mprotect(..., PROT_EXEC)` inside the arena. That was stricter than Linux and
prevented JIT runtimes from starting. Stage 13 removes the policy:

- anonymous executable mappings use the existing trusted mapping trampoline;
- `mprotect(2)` is continued to the real sandbox task;
- the host kernel validates alignment, range coverage, and permission bits.

This project is explicitly not a hardened security boundary. A future
hardening stage could require W^X transitions rather than simultaneous RWX,
but that policy must be designed around real JIT behavior instead of silently
breaking compatibility.

## Remaining Divergences

- The arena is still finite and fixed-address; Linux and gVisor can use much
  more of the process address space.
- `munmap(2)` updates the free list but leaves the host VMA reserved.
- There is no per-page VMA metadata in the Sentry; the real kernel owns the
  effective protections. (A follow-up increment added a *descriptive* VMA
  table — ranges, protections, and backing — that is updated at staged
  mappings; see [`address-space-model.md`](address-space-model.md). It still
  does not enforce anything.)
- V8 probes `io_uring_setup(2)` and receives `ENOSYS`; Node falls back to its
  non-io_uring path. `io_uring` remains explicitly out of scope.

## Pipe-Backed Standard Output

Node initializes pipe-backed stdout by issuing `FIONBIO` before registering
the descriptor with its event loop. Identity stdio descriptors continue that
ioctl to the real sandbox fd, while Sentry-created virtual pipes update their
virtual `O_NONBLOCK` status. Returning `ENOTTY` here made Node report
`Error: open ENOTTY` only when its output was captured by a pipe.

libuv also calls `fcntl(F_GETFL)` and uses the access mode to classify the
descriptor. Avisor previously returned only its synthetic
`O_APPEND|O_NONBLOCK` bits, which made writable stdout look like
`O_RDONLY == 0`; Node then exited successfully without writing buffered
console output. Inherited stdio, tty, and real descriptors now obtain
`F_GETFL` and apply `F_SETFL` through their represented host open
description.

Finally, epoll readiness for inherited descriptors comes from host
`poll(2)`. The zero-time readiness snapshot and blocking wait both preserve
the registered read/write mask, so pipe-backed stdout can report `EPOLLOUT`
instead of being polled only for `POLLIN`. This is a deliberate identity-fd
bridge; Sentry-owned descriptors continue to use virtual readiness.
