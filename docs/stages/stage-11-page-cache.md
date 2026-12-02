# Stage 11 — Page Cache and Coherent mmap

**Milestone:** `MAP_SHARED` file mappings are coherent — the fixture's five
checks pass (copy-in visible, msync write-back, fork coherence, munmap
write-back, shared-anonymous coherence across fork) and the full suite
(33/33) is green.

**History:** replaces Stage 6's eager file snapshots (coherent never). This
stage's commit:
[`COMMIT_HASH`](https://github.com/hustxiaoc/microvisor/commit/COMMIT_HASH).

## Concepts learned

**Coherence needs a shared physical copy, and we already had one waiting.**
Demand paging is impossible without a fault mechanism (userfaultfd is out
of scope), so the file must be copied in eagerly. The Stage 6 mistake was
copying into the *private* arena: every process got its own snapshot, and
fork COW'd even `MAP_SHARED|ANONYMOUS` mappings. The fix is a **shared
arena**: one `MAP_SHARED` anonymous object pre-mapped at spawn
(`SHARED_ARENA_BASE`), so every sandbox process sees the same physical
pages at the same address — the coherence domain. A *global* allocator in
the Kernel hands out ranges (per-process free lists would hand the same
physical range to two processes).

**A page cache keyed by extent.** `(dev, ino, offset, len)` → one arena
range, refcounted. Two mmaps of the same extent share it; overlapping but
non-identical extents get separate copies (a documented incoherence window
— a real page cache works per page, we work per extent). Write-back
re-opens the file by path (`FdEntry::File` now carries it) because the
guest's fid may be closed by sync time. `msync` writes back overlapping
extents; `munmap` and `exit_group` release references (write-back at
zero); fork bumps refcounts (the pages are already shared).

**Per-process protections need a trampoline.** The shared arena is
pre-mapped RW; a `PROT_READ` mapping needs an mprotect, which must run in
the calling process (VMA splits are per-process). The Stage 6 trampoline
gained an mprotect-only kind for exactly this.

## What was built

- `SHARED_ARENA_BASE/LEN` + the loader pre-mapping it `MAP_SHARED`
  (survives fork and exec; the exec trampoline never touches it).
- `shared.rs`: the global arena allocator, the extent cache, write-back,
  and the mmap/msync/munmap/exit/fork logic.
- `FdEntry::File` carries its root-relative path for write-back.
- `MAP_SHARED|ANONYMOUS` routed to the shared arena (fixing the Stage 1
  COW wrongness); writable `MAP_SHARED` file mappings enabled (Stage 6
  refused them `EACCES`).

## Run and verify

```sh
cargo test --workspace
cargo test --test syscalls stage11 -- --nocapture
```

## Known limitations and divergences

- **No demand paging**: the whole extent is copied at mmap time (files
  larger than the arena fail `ENOMEM`).
- **Extent-granular coherence**: overlapping non-identical extents are
  separate copies (documented incoherence window).
- **Write-back is at sync points** (msync/munmap/exit), not kernel
  writeback; a file deleted before write-back loses the dirty pages (like
  an eviction would).
- **Partial munmap of a cached extent** leaves the extent cached until the
  last exact-range release or exit (documented).
