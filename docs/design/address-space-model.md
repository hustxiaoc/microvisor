# Address-Space Model Design

This note records the Sentry's address-space model: the per-process
`AddressSpace` (formerly `ToyMemory`) that combines the Stage 1 toy allocator
with a sorted VMA table. The table is the first prerequisite for
container checkpoint/restore: a snapshot must be able to answer "what is
mapped here, with which protection, and what backs these bytes?" before it can
start moving pages.

Scope of this increment:

- a descriptive VMA table maintained by `mmap`, `munmap`, `mprotect`,
  `mremap`, `brk`, and `execve`;
- Linux-compatible zeroing when the program break grows;
- shared-arena and shared page-cache mappings recorded per process.

It does **not** yet serialize the table, capture registers, or own real page
backing. Those are follow-up increments described under "Checkpoint path".

## Native Linux Model

Linux describes one address space with `struct mm_struct` and a collection of
`struct vm_area_struct` (VMA) objects, historically a red-black tree and now
also a maple tree (`include/linux/mm_types.h`). Each VMA is page-aligned and
records its start/end, `vm_flags` (protection), and file/backing information.

The operations this document mirrors:

- `mmap(2)` (`mm/mmap.c:do_mmap`) finds or reserves a hole. `MAP_FIXED`
  replaces whatever the range covered, which forces the kernel to split or
  delete overlapping VMAs.
- `munmap(2)` (`mm/mmap.c:do_munmap`) removes the range and splits the
  boundary VMAs; unmapping a hole succeeds.
- `mprotect(2)` (`mm/mprotect.c:mprotect_fixup`) splits VMAs at the request
  boundaries and rewrites `vm_flags` for the covered pieces.
- `mremap(2)` (`mm/mremap.c`) either grows/shrinks in place or moves the VMA,
  and can merge adjacent compatible VMAs.
- `brk(2)` (`mm/mmap.c:do_brk_flags`) maps new anonymous pages when the break
  grows and unmaps pages when it shrinks. A re-grown heap is therefore zero.

The kernel is the authority: these structures drive page-fault handling and
permission enforcement.

## gVisor Model

gVisor's [`pkg/sentry/mm`](https://github.com/google/gvisor/tree/master/pkg/sentry/mm)
contains an `mm.MemoryManager` owning a list of `vma` objects. The Sentry
decides the virtual layout and protection; a platform object
(`pkg/sentry/platform`) applies mappings in the application's address space.
Checkpointing walks the same VMA list to serialize the address space.

Avisor shares the "Sentry decides the layout" idea but not the "Sentry owns
the address space" part: seccomp user notification lets the supervisor answer
syscalls, not inject mappings into another process. The child pre-maps large
arenas and a trusted child-side trampoline materializes mappings on request
(Stages 1 and 6). Consequently Avisor has two descriptions of one address
space:

1. the host kernel's real VMAs, which enforce everything; and
2. the Sentry's model, which decides allocation and now records intent.

This design deliberately keeps (2) **descriptive**. Making it authoritative
would require owning page tables and fault handling, which is a much larger
platform rewrite.

## Data Model

`crates/avisor-sentry/src/loader/mem.rs` defines:

```text
AddressSpace {
    brk: BrkTracker,               // program break inside the brk arena
    mmap_arena: Arena,             // first-fit allocator over the mmap arena
    mappings: BTreeMap<u64, Mapping>,  // VMA table keyed by start address
}

Mapping {
    range: Range,                  // page-aligned [start, start + len)
    prot: u32,                     // PROT_* bits
    backing: Backing,              // what holds the bytes
}
```

`Backing` is the checkpoint-relevant classification:

| Variant | Meaning | Checkpoint action |
|---|---|---|
| `Anonymous` | `brk` heap and `MAP_PRIVATE\|MAP_ANONYMOUS` | dump pages |
| `SharedAnonymous` | `MAP_SHARED\|MAP_ANONYMOUS` in the shared arena | re-attach to the shared arena |
| `File { path, offset, shared: false }` | Stage 6 point-in-time file snapshot | dump, or re-read through the Gofer |
| `File { path, offset, shared: true }` | Stage 11 page-cache extent in the shared arena | re-attach to the shared page cache |
| `Image` | loaded ELF `PT_LOAD` span | re-map the same program image |
| `Vdso` | Stage 18 vDSO blob | re-map the current blob, never dump |

### Invariants

- Every `Mapping.range` is page-aligned and non-empty.
- Entries are sorted by start address and disjoint. A lookup is therefore a
  predecessor query (`range(..=addr).next_back()`) plus an end check.
- `page_range()` rounds a requested range down at the start and up at the end,
  matching the page granularity of `mmap`/`munmap`/`mprotect`.
- The heap entry always covers exactly `[brk.base, brk.current)`; the rest of
  the pre-mapped brk arena is not claimed as mapped.
- Image segments are inserted in plan order, so a page shared by adjacent
  segments gets the last segment's protection — the same rule the loader's
  `mprotect` loop applies.

### Operations

- `map(range, prot, backing)`: insert with `MAP_FIXED` semantics. Overlapping
  entries are split or removed first; the new mapping wins.
- `unmap(range) -> Vec<Mapping>`: remove and split boundaries, returning the
  covered pieces for bookkeeping. A hole is a successful no-op.
- `protect(range, prot) -> bool`: split at the request boundaries and rewrite
  only the covered pieces; reports whether anything was covered.
- `sync_brk()`: rebuild the heap entry after a break change.
- `from_plan(plan)`: seed image segments (including the vDSO) and the empty
  heap. Also used to reset the model at `execve`.
- `standalone()`: the standard arenas without an image, for the defensive
  `Process::fallback` path.

## Where the Table Is Updated

| Syscall | Allocator action | VMA action | Success signal |
|---|---|---|---|
| anonymous `mmap` | `Arena::alloc` | `map(Anonymous)` | `Response::is_staged()` |
| `mmap MAP_FIXED` | `Arena::alloc_at` (or already allocated) | `map()` overwrites | `is_staged()` |
| file `mmap` (private) | `Arena::alloc` / `alloc_at` | `map(File { shared: false })` | `is_staged()` |
| file/anonymous `MAP_SHARED` | shared arena | `map(File { shared: true })` or `map(SharedAnonymous)` | `is_staged()` |
| `munmap` | `Arena::free` | `unmap()` | immediate |
| `mprotect` | none | `protect()` | record before CONTINUE |
| `mremap` shrink | `Arena::free` tail | `unmap()` tail | immediate |
| `mremap` in-place grow | `Arena::alloc_at` tail | `map()` tail with source prot/backing | `is_staged()` |
| `mremap` move | alloc destination, free source | `unmap()` source, `map()` destination | `is_staged()` |
| `brk` | `BrkTracker::set` | `sync_brk()` | immediate |
| `execve` | new arenas | `AddressSpace::from_plan` | staging accepted |

### The staging success signal

The Sentry cannot know synchronously that the child trampoline's `mmap` or
`mprotect` succeeded: staging answers the original syscall with `EINTR` and
the trampoline later replaces the saved `RAX`. `Response::is_staged()` (true
for `ReturnErrno(EINTR)`) is the acceptance signal, and the table is updated
only after it. If the trampoline itself later fails (for example a host
`ENOMEM`), the record is briefly optimistic; the guest sees the real error and
the next operation on that range corrects the record. This is the same
trade-off as `mprotect`, which always CONTINUEs.

`sys_mmap` additionally validates page alignment for anonymous `MAP_FIXED`
before staging; previously an unaligned fixed request could fail invisibly in
the host after allocation bookkeeping had already changed.

## Heap-Growth Zeroing

Linux unmaps pages above the break, so a shrink followed by a re-grow observes
zeros. Avisor maps the whole brk arena once at load, so a naive tracker would
leave stale bytes readable. `sys_brk` now zero-fills `[old, new)` in bounded
chunks with `process_vm_writev(2)` from a static zero source. If the write
fails, the break is left unchanged and the old value is returned — `brk(2)`
has no errno with which to report failure.

Cost: one syscall per 8 KiB of growth, only on growth. Shrinking does no work.
The alternative — unmapping and re-mapping the arena — fights the pre-mapped
design and would require a trampoline round trip in a non-blocking handler.

## Divergences from Linux and gVisor

1. **The table is descriptive, not authoritative.** The host kernel owns the
   real VMAs and enforces protections; `mprotect` is CONTINUE. gVisor's VMA
   list drives faults because its platform owns the mappings.
2. **Arenas are never unmapped.** `munmap` only updates the free list and the
   table; the host VMA stays reserved so a later `mmap` can reuse the address
   without a trampoline mapping hole. Linux and gVisor can return the range to
   the kernel.
3. **Heap growth is zeroed by the Sentry**, not by a kernel unmap/re-map. The
   observable behavior matches Linux; the mechanism differs.
4. **The initial thread stack is not in the table yet.** `loader::load`
   allocates it at a kernel-chosen address in the child, and the parent never
   learns it. Recording it requires publishing the stack `Range` through the
   spawn handoff page — a follow-up.
5. **The shared arena is modeled per process.** Each process records the
   shared extents it references. The global page cache (`SharedState`) remains
   the owner of the physical copy, refcounts, and write-back.
6. **File mappings are point-in-time snapshots** (Stage 6), not demand-paged
   page-cache attachments. `Backing::File` records the source extent so a
   checkpoint can dump or re-read it.
7. **No per-page state.** Dirty bits, `mlock`, `madvise`, `msync` intervals,
   and NUMA policy are not tracked. They are outside the current scope and
   would need a real page manager first.
8. **`MREMAP_FIXED` remains unsupported** (pre-existing toy scope); only
   `MREMAP_MAYMOVE` is honored.
9. **Segment boundary pages follow insertion order.** Linux may keep the
   first or last segment's permissions depending on mapping order; Avisor
   matches its loader, where the last `mprotect` wins.

## Checkpoint Path Enabled by This

With the table in place, the next increments are:

1. **Publish the stack range** through `HandoffPage` so the model is complete.
2. **Export**: serialize `mappings()` with `Backing` and read bytes for
   `Anonymous`/private `File` through `process_vm_readv(2)`. `Image` and
   `Vdso` are re-derived; shared extents are re-attached by cache key.
3. **Real page backing**: move from pre-mapped anonymous arenas to
   `memfd_create(2)`-backed regions so the Sentry owns an exportable object
   and restore can map the same bytes back.
4. **Registers and thread state**: `ptrace` register capture at a consistent
   freeze point (the Sentry currently has no `ptrace` path).
5. **`Kernel` state export**: tasks, fd table, signals, and the netstack
   (smoltcp has no stable serializer, so sockets need an explicit export).

Without step 3 the table describes the address space but the bytes still live
only in the guest's host mappings.

## Testing

Unit tests in `loader/mem.rs`:

- `map_replaces_and_splits_overlapping_vma`
- `unmap_splits_boundaries_and_reports_removed_piece`
- `protect_splits_and_rewrites_covered_pages`
- `sync_brk_tracks_the_current_break`
- the existing arena and `brk` contract tests

Integration coverage: `tests/programs/mem.c` now grows the heap, fills it,
shrinks it, re-grows it, and verifies the re-grown pages are zero — run both
natively and under Avisor so the comparison is against real Linux. The full
`tests/syscalls.rs` suite (84 tests) covers mmap, mremap, shared mappings,
exec, fork, vDSO, and dynamic loading paths that touch the model.

## References

- `man 2 mmap`, `man 2 munmap`, `man 2 mprotect`, `man 2 mremap`,
  `man 2 brk`
- Linux `include/linux/mm_types.h`, `mm/mmap.c`, `mm/mprotect.c`,
  `mm/mremap.c`
- gVisor
  [`pkg/sentry/mm`](https://github.com/google/gvisor/tree/master/pkg/sentry/mm)
  and [`pkg/sentry/platform`](https://github.com/google/gvisor/tree/master/pkg/sentry/platform)
- Avisor design records:
  [`stage-13-large-address-spaces.md`](stage-13-large-address-spaces.md)
  (arena sizing and JIT permissions),
  [`stage-11-page-cache.md`](../stages/stage-11-page-cache.md) (shared arena),
  [`stage-6-dynamic-loading.md`](stage-6-dynamic-loading.md) (file snapshots)
