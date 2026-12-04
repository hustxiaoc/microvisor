//! The sandbox address-space model: the toy virtual-memory allocator plus the
//! VMA table, a sketch of gVisor's
//! [`pkg/sentry/mm`](https://github.com/google/gvisor/tree/master/pkg/sentry/mm).
//!
//! ## Why an arena?
//!
//! seccomp-notify cannot inject a `mmap` into the sandboxed process: the
//! supervisor answers syscalls, it cannot *perform* them in the child's
//! address space. So the child pre-maps two large anonymous arenas *before*
//! it jumps to the program entry (see [`crate::loader`]):
//!
//! - the **brk arena**, right after the program's BSS — backs `brk(2)`;
//! - the **mmap arena**, at a fixed high address — backs anonymous and
//!   Stage 6 snapshot-based file `mmap(2)`.
//!
//! Because the pages are already mapped (read/write, `MAP_NORESERVE`), the
//! sentry can satisfy `brk`/`mmap` purely in software: it decides *which*
//! sub-range the sandbox gets and returns the address; the child can use the
//! memory immediately. This mirrors gVisor conceptually — the Sentry owns the
//! sandbox's address space and hands out pieces of it — with the "owning"
//! reduced to "pre-mapping".
//!
//! ## What "toy" means here
//!
//! - First-fit free list over the mmap arena, with coalescing on free.
//! - `munmap` inside the arena only updates the free list; pages stay mapped
//!   (no memory is returned to the kernel — fine at this scale).
//! - The 4 GiB private arena is a sparse virtual reservation; untouched
//!   runtime subspaces do not commit physical memory or swap.
//! - No demand paging or coherent page cache. File mappings are eager
//!   snapshots populated by the trusted child trampoline.
//! - Mappings are rematerialized when an arena range is reused so stale
//!   protections and contents cannot leak; the VMA table below is the record
//!   of what the guest currently believes is mapped.
//! - All state is behind one `Mutex` in the supervisor; correctness over speed.
//!
//! ## The VMA table (checkpoint groundwork)
//!
//! Free lists alone cannot describe an address space for checkpoint/restore:
//! a snapshot must know every mapped range, its protection, and what backs
//! its bytes. `AddressSpace` therefore also keeps a sorted, disjoint table of
//! [`Mapping`]s, mirroring Linux's `struct vm_area_struct` list and gVisor's
//! `pkg/sentry/mm` VMA list. The host kernel remains the enforcer — notably
//! `mprotect(2)` is answered with CONTINUE — while the table is the Sentry's
//! authoritative model of what the guest address space contains.
//! `MAP_FIXED`, `munmap(2)`, and `mremap(2)` express themselves as
//! overwrites, splits, and moves of this table.
//!
//! The table is deliberately *descriptive*, not an allocator: allocation and
//! free-list coalescing stay in [`Arena`]/[`BrkTracker`], so the existing
//! mmap arena semantics (a sparse 4 GiB reservation) are unchanged.

use std::collections::BTreeMap;

use avisor_abi::{page_ceil, page_floor, PROT_READ, PROT_WRITE};

/// A range of virtual addresses `[start, start + len)` inside one arena.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {    /// First address.
    pub start: u64,
    /// Length in bytes (page-aligned by construction).
    pub len: u64,
}

impl Range {
    /// One past the last address.
    pub fn end(&self) -> u64 {
        self.start + self.len
    }

    /// Whether `other` lies completely inside `self`.
    pub fn contains(&self, other: &Range) -> bool {
        other.start >= self.start && other.end() <= self.end()
    }

    /// Whether the two ranges overlap at all.
    pub fn overlaps(&self, other: &Range) -> bool {
        self.start < other.end() && other.start < self.end()
    }
}

/// What holds the bytes of one [`Mapping`].
///
/// This is the field a checkpoint serializes instead of raw memory: the
/// backing says whether the pages must be dumped (`Anonymous`, `File`),
/// re-derived at restore (`Image`, `Vdso`), or re-attached to the sandbox's
/// shared page-cache arena (`File { shared: true }`, `SharedAnonymous`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Backing {
    /// Anonymous zero-filled memory: the `brk` heap and `MAP_PRIVATE |
    /// MAP_ANONYMOUS` mappings. Contents live only in the guest.
    Anonymous,
    /// `MAP_SHARED | MAP_ANONYMOUS`: pages of the sandbox-wide shared arena
    /// (`crate::loader::SHARED_ARENA_BASE`), visible to every sandbox process.
    SharedAnonymous,
    /// A point-in-time snapshot of file bytes taken through the Gofer at
    /// `mmap(2)` time (Stage 6). `shared` selects the Stage 11 page-cache
    /// path: the range is a shared-arena extent, not a private copy.
    File {
        /// Guest-absolute path the snapshot was read from.
        path: String,
        /// File offset of the first snapshot byte.
        offset: u64,
        /// `true` for the page-cache (`MAP_SHARED`) path.
        shared: bool,
    },
    /// A loaded ELF `PT_LOAD` span (main executable or interpreter). The
    /// bytes are the image the loader mapped; a checkpoint records the span
    /// and re-maps the same program image on restore.
    Image,
    /// The vDSO blob (Stage 18). Restore maps the current blob instead of
    /// checkpointing these bytes — the elf/vvar calibration is host-derived.
    Vdso,
}

/// One virtual-memory area: a half-open, page-aligned address range with its
/// protection and backing.
///
/// Mirrors one `struct vm_area_struct` (and gVisor's `mm.vma`). `AddressSpace`
/// keeps these sorted by start address and disjoint, so a lookup is an
/// `O(log n)` predecessor query and a range operation is a split/overwrite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping {
    /// Page-aligned `[start, end)` of the area.
    pub range: Range,
    /// `PROT_*` bits currently applied to the range.
    pub prot: u32,
    /// What holds the bytes.
    pub backing: Backing,
}

/// Normalize a range to the page boundaries it touches.
///
/// `mmap(2)`/`munmap(2)`/`mprotect(2)` are page-granular: the kernel rounds
/// the start down and the end up before touching VMAs. Doing the same here
/// keeps the table aligned with the host's actual mappings even when a caller
/// passes an unaligned length (which `munmap` explicitly tolerates).
fn page_range(range: Range) -> Range {
    let start = page_floor(range.start);
    let end = page_ceil(range.start.saturating_add(range.len));
    Range {
        start,
        len: end.saturating_sub(start),
    }
}

/// First-fit free-list allocator over one contiguous arena.
///
/// Free ranges are kept in a `BTreeMap<start, len>` so allocation, freeing,
/// and coalescing are all simple ordered-map operations.
///
/// `Clone` (Stage 4): a forked child inherits a *copy* of the parent's
/// address-space layout, so the free-list copy describes the child's own
/// (identical) arena exactly.
#[derive(Debug, Clone)]
pub struct Arena {
    /// The whole arena, for containment checks.
    bounds: Range,
    /// Currently free sub-ranges, keyed by start address.
    free: BTreeMap<u64, u64>,
}

impl Arena {
    /// Manage the whole `bounds` range as free memory.
    pub fn new(bounds: Range) -> Self {
        let mut free = BTreeMap::new();
        free.insert(bounds.start, bounds.len);
        Self { bounds, free }
    }

    /// The arena's outer bounds.
    pub fn bounds(&self) -> Range {
        self.bounds
    }

    /// Whether `range` lies entirely within the arena.
    pub fn contains(&self, range: &Range) -> bool {
        self.bounds.contains(range)
    }

    /// Allocate `len` bytes (rounded up to a page) anywhere in the arena.
    /// Returns the start address, or `None` if no free range fits.
    pub fn alloc(&mut self, len: u64) -> Option<u64> {
        let len = page_ceil(len);
        if len == 0 {
            return None;
        }
        // First fit: the lowest-address free range large enough.
        let candidate = self
            .free
            .iter()
            .find(|(_, range_len)| **range_len >= len)
            .map(|(&start, &range_len)| (start, range_len));
        let (start, range_len) = candidate?;
        self.free.remove(&start);
        if range_len > len {
            // Return the tail to the free list.
            self.free.insert(start + len, range_len - len);
        }
        Some(start)
    }

    /// Allocate exactly `range` (MAP_FIXED semantics). Fails unless the whole
    /// range is currently free.
    pub fn alloc_at(&mut self, range: Range) -> bool {
        let len = page_ceil(range.len);
        let range = Range { start: page_floor(range.start), len };
        if !self.bounds.contains(&range) {
            return false;
        }
        // Find the free range that would contain it.
        let host = self
            .free
            .range(..=range.start)
            .next_back()
            .map(|(&start, &len)| Range { start, len });
        let Some(host) = host else { return false };
        if !host.contains(&range) {
            return false;
        }
        // Split the host into (optionally) a prefix and a suffix around it.
        self.free.remove(&host.start);
        if host.start < range.start {
            self.free.insert(host.start, range.start - host.start);
        }
        if range.end() < host.end() {
            self.free.insert(range.end(), host.end() - range.end());
        }
        true
    }

    /// Return `range` to the free list, coalescing with neighbors.
    ///
    /// Only call this for ranges previously handed out by this arena —
    /// double-freeing corrupts the toy allocator (a real mm tracks
    /// allocations; we keep the toy honest with a debug assertion).
    pub fn free(&mut self, range: Range) {
        let range = Range {
            start: page_floor(range.start),
            len: page_ceil(range.len),
        };
        debug_assert!(self.bounds.contains(&range), "free outside arena");
        debug_assert!(
            self.free
                .iter()
                .all(|(&s, &l)| !Range { start: s, len: l }.overlaps(&range)),
            "double free in toy allocator"
        );
        let mut start = range.start;
        let mut len = range.len;
        // Coalesce with the previous free range if it ends where we start.
        if let Some((&prev_start, &prev_len)) = self.free.range(..start).next_back()
            && prev_start + prev_len == start
        {
            self.free.remove(&prev_start);
            start = prev_start;
            len += prev_len;
        }
        // Coalesce with the next free range if we end where it starts.
        if let Some((&next_start, &next_len)) = self.free.range(start..).next()
            && start + len == next_start
        {
            self.free.remove(&next_start);
            len += next_len;
        }
        self.free.insert(start, len);
    }

    /// Whether `range` is currently allocated (i.e. not free). Used by the
    /// munmap handler to decide between virtual-free and CONTINUE.
    pub fn is_allocated(&self, range: &Range) -> bool {
        self.bounds.contains(range)
            && self
                .free
                .iter()
                .all(|(&s, &l)| !Range { start: s, len: l }.overlaps(range))
    }
}

/// The Sentry's mutable model of one sandbox address space: the program
/// break tracker, the anonymous-mmap arena allocator, and the VMA table.
///
/// `Clone` is the fork copy: a forked child's address space is a COW copy
/// of the parent's, so the parent's free-list and VMA table describe the
/// child's arena exactly until one of them mutates it.
#[derive(Debug, Clone)]
pub struct AddressSpace {
    /// The program break, backed by the pre-mapped brk arena.
    pub brk: BrkTracker,
    /// The anonymous and file-mmap free list, backed by the pre-mapped arena.
    pub mmap_arena: Arena,
    /// Disjoint mappings keyed by start address.
    mappings: BTreeMap<u64, Mapping>,
}

impl AddressSpace {
    /// Build the model from a load plan (also used to reset it at exec).
    ///
    /// Seeds the VMA table with the program image segments, including the
    /// vDSO, and with the initial (empty) heap. Boundary pages shared by
    /// adjacent segments resolve in segment order, matching the loader's
    /// "last segment sets the page protection" behavior.
    ///
    /// The initial thread stack is allocated by [`crate::loader::load`] at a
    /// kernel-chosen address the Sentry does not learn yet; recording it
    /// requires extending the spawn handoff page, a follow-up to this model.
    pub fn from_plan(plan: &crate::loader::LoadPlan) -> Self {
        let mut memory = Self {
            brk: plan.brk.clone(),
            mmap_arena: Arena::new(plan.mmap_arena),
            mappings: BTreeMap::new(),
        };
        for segment in &plan.segments {
            let start = page_floor(segment.vaddr);
            let end = page_ceil(segment.vaddr.saturating_add(segment.memsz));
            if end <= start {
                continue;
            }
            // The vDSO joins the same segment/image-span list as the program
            // (see `loader::attach_vdso`); its base is far above every
            // program and interpreter span, so the address is a reliable
            // discriminator for "re-map, do not checkpoint".
            let backing = if plan.vdso_base.is_some() && segment.vaddr >= crate::loader::VDSO_BASE {
                Backing::Vdso
            } else {
                Backing::Image
            };
            memory.map(
                Range {
                    start,
                    len: end - start,
                },
                segment.prot as u32,
                backing,
            );
        }
        memory.sync_brk();
        memory
    }

    /// A standalone address-space model with the standard arenas and no
    /// program image — the defensive `Process::fallback` uses it when a fork
    /// snapshot is missing.
    pub fn standalone() -> Self {
        use crate::loader::{BRK_ARENA_LEN, DYN_LOAD_BASE, MMAP_ARENA_BASE, MMAP_ARENA_LEN};
        let mut memory = Self {
            brk: BrkTracker::new(DYN_LOAD_BASE, BRK_ARENA_LEN),
            mmap_arena: Arena::new(Range {
                start: MMAP_ARENA_BASE,
                len: MMAP_ARENA_LEN,
            }),
            mappings: BTreeMap::new(),
        };
        memory.sync_brk();
        memory
    }

    /// Insert or replace `range` in the VMA table.
    ///
    /// Overlaps resolve with `MAP_FIXED` semantics: the new mapping wins and
    /// the covered parts of previous mappings are removed. Callers that
    /// materialize through the child trampoline should only call this once
    /// the staging request was accepted (`Response::is_staged`).
    pub fn map(&mut self, range: Range, prot: u32, backing: Backing) {
        let range = page_range(range);
        if range.len == 0 {
            return;
        }
        // Drop (and split) whatever this mapping replaces.
        self.unmap(range);
        self.mappings
            .insert(range.start, Mapping { range, prot, backing });
    }

    /// Remove `range` from the VMA table, splitting boundary mappings.
    ///
    /// Returns the removed pieces in address order. Linux `munmap(2)`
    /// succeeds even on holes, so callers do not need the return value to
    /// decide success; it exists for checkpoint bookkeeping.
    pub fn unmap(&mut self, range: Range) -> Vec<Mapping> {
        let range = page_range(range);
        if range.len == 0 {
            return Vec::new();
        }
        // Collect first: mutating the map while iterating would invalidate
        // the borrow, and the set of starts is small (VMAs, not pages).
        let starts: Vec<u64> = self
            .mappings
            .range(..range.end())
            .filter(|(_, mapping)| mapping.range.end() > range.start)
            .map(|(&start, _)| start)
            .collect();
        let mut removed = Vec::with_capacity(starts.len());
        for start in starts {
            let Some(mapping) = self.mappings.remove(&start) else {
                continue;
            };
            let kept_start = mapping.range.start.max(range.start);
            let kept_end = mapping.range.end().min(range.end());
            removed.push(Mapping {
                range: Range {
                    start: kept_start,
                    len: kept_end - kept_start,
                },
                prot: mapping.prot,
                backing: mapping.backing.clone(),
            });
            // Keep the prefix left of the unmapped interval.
            if mapping.range.start < range.start {
                let len = range.start - mapping.range.start;
                self.mappings.insert(
                    mapping.range.start,
                    Mapping {
                        range: Range {
                            start: mapping.range.start,
                            len,
                        },
                        prot: mapping.prot,
                        backing: mapping.backing.clone(),
                    },
                );
            }
            // Keep the suffix right of the unmapped interval.
            if mapping.range.end() > range.end() {
                let len = mapping.range.end() - range.end();
                self.mappings.insert(
                    range.end(),
                    Mapping {
                        range: Range {
                            start: range.end(),
                            len,
                        },
                        prot: mapping.prot,
                        backing: mapping.backing,
                    },
                );
            }
        }
        removed
    }

    /// Apply `prot` to every mapping intersecting `range`.
    ///
    /// Returns whether any mapping was covered. Partial coverage splits the
    /// boundary mappings, exactly like `mprotect(2)` splits VMAs. The host
    /// kernel applies the real protection (the handler replies CONTINUE);
    /// this keeps the Sentry's model in step.
    pub fn protect(&mut self, range: Range, prot: u32) -> bool {
        let range = page_range(range);
        if range.len == 0 {
            return false;
        }
        let starts: Vec<u64> = self
            .mappings
            .range(..range.end())
            .filter(|(_, mapping)| mapping.range.end() > range.start)
            .map(|(&start, _)| start)
            .collect();
        if starts.is_empty() {
            return false;
        }
        for start in starts {
            let Some(mapping) = self.mappings.remove(&start) else {
                continue;
            };
            if mapping.range.start < range.start {
                let len = range.start - mapping.range.start;
                self.mappings.insert(
                    mapping.range.start,
                    Mapping {
                        range: Range {
                            start: mapping.range.start,
                            len,
                        },
                        prot: mapping.prot,
                        backing: mapping.backing.clone(),
                    },
                );
            }
            if mapping.range.end() > range.end() {
                let len = mapping.range.end() - range.end();
                self.mappings.insert(
                    range.end(),
                    Mapping {
                        range: Range {
                            start: range.end(),
                            len,
                        },
                        prot: mapping.prot,
                        backing: mapping.backing.clone(),
                    },
                );
            }
            let covered_start = mapping.range.start.max(range.start);
            let covered_end = mapping.range.end().min(range.end());
            self.mappings.insert(
                covered_start,
                Mapping {
                    range: Range {
                        start: covered_start,
                        len: covered_end - covered_start,
                    },
                    prot,
                    backing: mapping.backing,
                },
            );
        }
        true
    }

    /// The mapping containing `addr`, if any.
    pub fn lookup(&self, addr: u64) -> Option<&Mapping> {
        self.mappings
            .range(..=addr)
            .next_back()
            .map(|(_, mapping)| mapping)
            .filter(|mapping| addr < mapping.range.end())
    }

    /// All mappings in address order.
    pub fn mappings(&self) -> impl Iterator<Item = &Mapping> {
        self.mappings.values()
    }

    /// Rebuild the heap entry so it exactly covers `[brk.base, brk.current)`.
    ///
    /// The brk arena is pre-mapped as a whole, but Linux only considers
    /// `[base, current)` mapped; the table must not claim more. Call after
    /// every change to the break.
    pub fn sync_brk(&mut self) {
        let arena = self.brk.arena();
        // The heap is always the lowest part of its arena, so dropping the
        // arena range cannot erase a non-heap mapping.
        self.unmap(arena);
        let current = self.brk.current();
        if current > arena.start {
            self.map(
                Range {
                    start: arena.start,
                    len: current - arena.start,
                },
                PROT_READ | PROT_WRITE,
                Backing::Anonymous,
            );
        }
    }
}

/// The program break (`brk(2)`) tracker.
///
/// The kernel's contract (`man 2 brk`): `brk(addr)` sets the break to `addr`
/// and returns the new break; on failure — or when called as `brk(0)` — it
/// returns the *current* break, never an errno. Our break lives inside the
/// brk arena the loader pre-mapped after the program's BSS.
///
/// `Clone` (Stage 4): fork copies the break like the kernel copies the mm.
#[derive(Debug, Clone)]
pub struct BrkTracker {
    /// Lowest legal break: end of the program image, page-aligned.
    base: u64,
    /// Current break.
    current: u64,
    /// Highest legal break: base + brk arena size.
    max: u64,
}

impl BrkTracker {
    /// Create a tracker for an image ending at `image_end` with an arena of
    /// `arena_len` bytes.
    pub fn new(image_end: u64, arena_len: u64) -> Self {
        let base = page_ceil(image_end);
        Self {
            base,
            current: base,
            max: base + arena_len,
        }
    }

    /// The arena the loader must pre-map: `[base, max)`.
    pub fn arena(&self) -> Range {
        Range {
            start: self.base,
            len: self.max - self.base,
        }
    }

    /// The current break.
    pub fn current(&self) -> u64 {
        self.current
    }

    /// The break `addr` would produce without mutating state: `addr` when it
    /// lies inside `[base, max]`, otherwise the current break (the kernel's
    /// "cannot honor, report the current break" rule).
    ///
    /// Splitting the decision out of [`BrkTracker::brk`] lets the handler
    /// zero newly exposed pages *before* committing: a failed zero-fill must
    /// leave the break untouched, because `brk(2)` has no errno to report.
    pub fn candidate(&self, addr: u64) -> u64 {
        if addr >= self.base && addr <= self.max {
            addr
        } else {
            self.current
        }
    }

    /// Commit `addr` if it is inside the arena; return the resulting break.
    pub fn set(&mut self, addr: u64) -> u64 {
        self.current = self.candidate(addr);
        self.current
    }

    /// Implement `brk(addr)` per the kernel contract above.
    pub fn brk(&mut self, addr: u64) -> u64 {
        // Requests outside [base, max] (including brk(0)) fail silently and
        // report the current break — exactly what the real kernel does when
        // it cannot honor a break.
        self.set(addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use avisor_abi::PAGE_SIZE;

    const A: u64 = 0x1000_0000;

    #[test]
    fn alloc_first_fit_and_free_coalesce() {
        let mut a = Arena::new(Range { start: A, len: 4 * PAGE_SIZE });
        let x = a.alloc(PAGE_SIZE).unwrap();
        let y = a.alloc(PAGE_SIZE).unwrap();
        assert_eq!(x, A);
        assert_eq!(y, A + PAGE_SIZE);
        a.free(Range { start: x, len: PAGE_SIZE });
        a.free(Range { start: y, len: PAGE_SIZE });
        // Coalesced: a two-page allocation fits again at the start.
        assert_eq!(a.alloc(2 * PAGE_SIZE), Some(A));
    }

    #[test]
    fn alloc_at_splits_and_respects_occupancy() {
        let mut a = Arena::new(Range { start: A, len: 4 * PAGE_SIZE });
        assert!(a.alloc_at(Range { start: A + PAGE_SIZE, len: PAGE_SIZE }));
        // Overlapping fixed allocation must fail.
        assert!(!a.alloc_at(Range { start: A + PAGE_SIZE, len: PAGE_SIZE }));
        // Neighbors still allocatable.
        assert!(a.alloc_at(Range { start: A, len: PAGE_SIZE }));
        assert!(a.alloc_at(Range { start: A + 2 * PAGE_SIZE, len: 2 * PAGE_SIZE }));
        // Arena exhausted.
        assert!(a.alloc(PAGE_SIZE).is_none());
    }

    #[test]
    fn brk_follows_kernel_contract() {
        let mut b = BrkTracker::new(0x400000 + 1234, 16 * PAGE_SIZE);
        let base = b.brk(0);
        assert_eq!(base, 0x401000); // page-aligned end of image
        assert_eq!(b.brk(base + 100), base + 100);
        assert_eq!(b.brk(0), base + 100); // brk(0) reports current
        assert_eq!(b.brk(base - 1), base + 100); // below base: ignored
        assert_eq!(b.brk(base + 16 * PAGE_SIZE + 1), base + 100); // beyond max: ignored
    }

    /// `MAP_FIXED` over an existing VMA replaces the middle and leaves the
    /// boundary pieces untouched — the split Linux performs on `do_mmap`.
    #[test]
    fn map_replaces_and_splits_overlapping_vma() {
        let mut mem = AddressSpace::standalone();
        mem.map(
            Range { start: A, len: 4 * PAGE_SIZE },
            PROT_READ,
            Backing::Anonymous,
        );
        mem.map(
            Range { start: A + PAGE_SIZE, len: 2 * PAGE_SIZE },
            PROT_READ | PROT_WRITE,
            Backing::SharedAnonymous,
        );
        let table: Vec<(u64, u64, u32, Backing)> = mem
            .mappings()
            .map(|m| (m.range.start, m.range.len, m.prot, m.backing.clone()))
            .collect();
        assert_eq!(
            table,
            vec![
                (A, PAGE_SIZE, PROT_READ, Backing::Anonymous),
                (
                    A + PAGE_SIZE,
                    2 * PAGE_SIZE,
                    PROT_READ | PROT_WRITE,
                    Backing::SharedAnonymous
                ),
                (A + 3 * PAGE_SIZE, PAGE_SIZE, PROT_READ, Backing::Anonymous),
            ]
        );
    }

    /// `munmap` of a middle slice splits the VMA and reports the removed
    /// piece, while the two surviving edges keep their own backing.
    #[test]
    fn unmap_splits_boundaries_and_reports_removed_piece() {
        let mut mem = AddressSpace::standalone();
        mem.map(
            Range { start: A, len: 4 * PAGE_SIZE },
            PROT_READ | PROT_WRITE,
            Backing::Anonymous,
        );
        let removed = mem.unmap(Range { start: A + PAGE_SIZE, len: 2 * PAGE_SIZE });
        assert_eq!(
            removed,
            vec![Mapping {
                range: Range {
                    start: A + PAGE_SIZE,
                    len: 2 * PAGE_SIZE
                },
                prot: PROT_READ | PROT_WRITE,
                backing: Backing::Anonymous,
            }]
        );
        assert!(mem.lookup(A).is_some());
        assert!(mem.lookup(A + PAGE_SIZE).is_none());
        assert!(mem.lookup(A + 2 * PAGE_SIZE).is_none());
        assert!(mem.lookup(A + 3 * PAGE_SIZE).is_some());
        // An unmapped hole is a successful no-op, like Linux `munmap`.
        assert!(mem.unmap(Range { start: A + PAGE_SIZE, len: 2 * PAGE_SIZE }).is_empty());
    }

    /// `mprotect` splits at the requested boundaries and only rewrites the
    /// covered pages, matching how the kernel splits VMAs.
    #[test]
    fn protect_splits_and_rewrites_covered_pages() {
        let mut mem = AddressSpace::standalone();
        mem.map(
            Range { start: A, len: 4 * PAGE_SIZE },
            PROT_READ | PROT_WRITE,
            Backing::Anonymous,
        );
        assert!(mem.protect(Range { start: A + PAGE_SIZE, len: 2 * PAGE_SIZE }, PROT_READ));
        let table: Vec<(u64, u64, u32)> = mem
            .mappings()
            .map(|m| (m.range.start, m.range.len, m.prot))
            .collect();
        assert_eq!(
            table,
            vec![
                (A, PAGE_SIZE, PROT_READ | PROT_WRITE),
                (A + PAGE_SIZE, 2 * PAGE_SIZE, PROT_READ),
                (A + 3 * PAGE_SIZE, PAGE_SIZE, PROT_READ | PROT_WRITE),
            ]
        );
        // Protecting an unrecorded range reports "nothing covered".
        assert!(!mem.protect(Range { start: A + 16 * PAGE_SIZE, len: PAGE_SIZE }, PROT_READ));
    }

    /// The heap entry tracks `[base, current)` and disappears at the base.
    #[test]
    fn sync_brk_tracks_the_current_break() {
        let mut mem = AddressSpace::standalone();
        let base = mem.brk.current();
        assert!(mem.lookup(base).is_none());
        mem.brk.set(base + 2 * PAGE_SIZE);
        mem.sync_brk();
        let heap = mem.lookup(base).expect("heap mapping");
        assert_eq!(
            heap.range,
            Range {
                start: base,
                len: 2 * PAGE_SIZE
            }
        );
        assert_eq!(heap.prot, PROT_READ | PROT_WRITE);
        assert_eq!(heap.backing, Backing::Anonymous);
        // Shrink back: the heap entry vanishes, and a partial shrink keeps
        // exactly the pages below the new break.
        mem.brk.set(base);
        mem.sync_brk();
        assert!(mem.lookup(base).is_none());
        mem.brk.set(base + PAGE_SIZE + 1);
        mem.sync_brk();
        assert_eq!(mem.lookup(base).unwrap().range.len, 2 * PAGE_SIZE);
    }
}
