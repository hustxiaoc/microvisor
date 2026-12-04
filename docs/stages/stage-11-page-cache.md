# Stage 11 — Page Cache and Coherent mmap

**Milestone:** `MAP_SHARED` file mappings are coherent — the fixture's five
checks pass (copy-in visible, msync write-back, fork coherence, munmap
write-back, shared-anonymous coherence across fork) and the full suite
(33/33) is green.

**History:** replaces Stage 6's eager file snapshots (coherent never). This
stage's commit:
[`5ad342d`](https://github.com/provon/avisor/commit/5ad342d).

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

**Unmapping uses page intervals, not byte lengths.** Linux accepts a
non-page-aligned `munmap(2)` length and rounds it up. Programs such as
`ldconfig` map a complete file and pass the exact file size back to
`munmap`; the shared cache must therefore normalize that length before
matching its page-rounded extent. Matching the raw byte length left every
scanned library cached and eventually exhausted the 256 MiB shared arena.
Reused pages can also retain the previous mapping's read-only protection in
the scanning process. A dedicated trusted trampoline now temporarily makes
the existing shared VMA writable, copies Gofer-sourced bytes, and restores
the requested protection without replacing the shared physical pages.
The transaction staging region matches the 256 MiB shared arena so a single
eager snapshot can also carry large libraries such as libLLVM.

## What was built

- `SHARED_ARENA_BASE/LEN` + the loader pre-mapping it `MAP_SHARED`
  (survives fork and exec; the exec trampoline never touches it).
- `shared.rs`: the global arena allocator, the extent cache, write-back,
  and the mmap/msync/munmap/exit/fork logic.
- `FdEntry::File` carries its root-relative path for write-back.
- `MAP_SHARED|ANONYMOUS` routed to the shared arena (fixing the Stage 1
  COW wrongness); writable `MAP_SHARED` file mappings enabled (Stage 6
  refused them `EACCES`).
- `munmap(2)` rounds its length up before shared-cache lookup and allocator
  release, matching Linux VMA semantics and allowing `ldconfig` to scan
  more than one arena's worth of distinct libraries.
- Shared-cache misses populate reused read-only extents in the target-side
  trusted trampoline; the Sentry still performs no host file I/O and the
  mapping remains backed by the same shared physical pages.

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
