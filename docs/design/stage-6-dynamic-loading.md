# Stage 6 Design: Dynamic Loading and Snapshot File Mappings

Stage 6 adds `PT_INTERP` loading and the file-backed `mmap(2)` operations used
by the glibc dynamic loader. It mirrors the responsibilities of gVisor's
[`pkg/sentry/loader`](https://github.com/google/gvisor/tree/master/pkg/sentry/loader)
and [`pkg/sentry/mm`](https://github.com/google/gvisor/tree/master/pkg/sentry/mm),
but deliberately uses eager file snapshots instead of a demand-paged,
coherent page cache.

## Native Linux

For an ELF containing `PT_INTERP`, the kernel:

1. maps the executable's `PT_LOAD` segments;
2. opens and maps the interpreter named by `PT_INTERP`;
3. places the executable entry in `AT_ENTRY` and the interpreter load bias in
   `AT_BASE`;
4. starts execution at the interpreter entry;
5. lets the interpreter open shared objects and map their segments with
   file-backed `mmap(2)`.

The first mapping of a shared object commonly reserves its entire span.
Subsequent `MAP_FIXED` mappings replace parts of that reservation with the
executable, read-only, and writable segments. An anonymous `MAP_FIXED` mapping
then supplies zero-filled BSS pages.

## Avisor

The launcher or virtual `execve(2)` reads the main ELF, parses `PT_INTERP`,
reads the interpreter relative to the sandbox root, and combines both images
into one load plan:

- main PIE bias: `0x1000_0000`;
- interpreter bias: `0x2000_0000`;
- initial instruction pointer: interpreter entry;
- `AT_ENTRY`: main executable entry;
- `AT_BASE`: interpreter bias.

At startup both files are launcher inputs read before the sandbox filter is
installed. During virtual `execve(2)`, both files are read through the Gofer.
The Sentry never opens a sandbox path directly.

## Why a trampoline is required

Seccomp user notification can answer a trapped syscall, but it cannot execute
`mmap(2)` in the target process. Returning an address from the pre-mapped arena
was sufficient for Stage 1 anonymous mappings, but it cannot:

- replace stale pages with zero-filled pages;
- apply per-mapping read/write/execute protections;
- create executable shared-library segments.

Stage 6 reuses the reserved `SIGUSR2` trampoline introduced for virtual
`execve(2)`:

1. the Sentry validates the mapping and reserves an arena range;
2. it reads the requested file interval through 9P;
3. it publishes the bytes and mapping metadata in the shared staging region;
4. it signals the exact trapped task and answers the original syscall with
   `EINTR`;
5. the trusted child trampoline performs an anonymous `MAP_FIXED`, copies the
   snapshot, applies `mprotect(2)`, and replaces the saved `RAX` in the signal
   `ucontext` with the requested mapping address;
6. `rt_sigreturn` resumes after the original `mmap(2)` as if it had returned
   normally.

The trampoline's own `mmap(2)` and `mprotect(2)` calls are explicitly
continued by the Sentry. The staging gate serializes all exec, signal, and file
mapping transactions.

The authorization counter for those continued calls is stored on the target
task, not on its shared process. This distinction matters for multithreaded
runtimes such as Node.js: sibling threads may issue ordinary `mmap(2)` calls
while one thread is inside the trampoline. A process-wide counter would let a
sibling consume the trampoline's authorization and leave the target thread
blocked with a partially materialized mapping.

The reserved signal handler uses `SA_NODEFER`. Virtual exec jumps directly to
the new image instead of returning through `rt_sigreturn`, so the kernel's
normal temporary signal mask would otherwise remain installed forever and
block later mapping transactions.

## Mapping semantics

Supported:

- `MAP_PRIVATE` file mappings;
- read-only `MAP_SHARED` file mappings;
- executable file mappings;
- `MAP_FIXED` file segment overlays inside the mmap arena;
- anonymous `MAP_FIXED` zero-filled BSS overlays;
- arbitrary page-aligned file offsets;
- files larger than one 9P message, using repeated `Tread` operations until
  an empty response indicates EOF.

Deliberate divergences:

- File mappings are eager snapshots, not demand-paged mappings.
- A file modification after `mmap(2)` is not reflected in an existing
  mapping.
- Writable `MAP_SHARED` is rejected with `EACCES`; dirty-page writeback is not
  implemented.
- File mappings consume the fixed private mmap arena. Stage 13 enlarged it
  from 256 MiB to a sparse 4 GiB reservation for modern runtimes such as V8.
- Virtual `execve(2)` reads executable files up to the 128 MiB staging
  capacity. The final admission check uses the loadable segment data plus the
  synthesized stack and relocation table, so large binaries such as Node.js
  are accepted when that actual transaction fits.
- `munmap(2)` updates the arena allocator but does not remove the host VMA.
  A later anonymous allocation rematerializes fresh pages so old bytes and
  protections cannot leak into the new mapping.
- There is no page cache or sharing of physical pages between mappings.

These choices are acceptable for the learning milestone because they preserve
the observable semantics required by dynamic loaders without introducing a
full page-fault subsystem or violating the Sentry/Gofer separation.

## Futex pass-through

Dynamically linked glibc executes `FUTEX_WAKE_PRIVATE` during startup. Sandbox
tasks are real host tasks, and their futex words reside in their real shared
address space, so `futex(2)` is explicitly continued. This preserves the
kernel's atomic wait/wake, timeout, priority-inheritance, and robust-list
semantics. It does not grant filesystem, network, or device capabilities.

## Security boundary

The sandbox never receives:

- a host descriptor for the executable, interpreter, or shared library;
- the Gofer socket;
- permission to issue an unmediated file `mmap(2)`.

File bytes cross the existing 9P boundary and are copied into anonymous child
pages. The trusted trampoline can issue real memory syscalls only while the
Sentry's bounded transaction counter is active. This is not equivalent to
gVisor's hardened address-space implementation, but it preserves Avisor's
learning-oriented Sentry/Gofer architecture.
