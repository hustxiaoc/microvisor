//! The toy virtual-memory allocator — Stage 1's sketch of gVisor's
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
//! - No page-level protection bookkeeping; mappings are rematerialized when
//!   an arena range is reused so stale protections and contents cannot leak.
//! - All state is behind one `Mutex` in the supervisor; correctness over speed.

use std::collections::BTreeMap;

use microvisor_abi::{page_ceil, page_floor};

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
/// break tracker plus the anonymous-mmap arena allocator (see the module
/// docs for why the arenas are pre-mapped and the allocator is "toy").
///
/// `Clone` is the fork copy: a forked child's address space is a COW copy
/// of the parent's, so the parent's free-list describes the child's arena
/// exactly until one of them mutates it.
#[derive(Debug, Clone)]
pub struct ToyMemory {
    /// The program break, backed by the pre-mapped brk arena.
    pub brk: BrkTracker,
    /// The anonymous and file-mmap free list, backed by the pre-mapped arena.
    pub mmap_arena: Arena,
}

impl ToyMemory {
    /// Build the model from a load plan (also used to reset it at exec).
    pub fn from_plan(plan: &crate::loader::LoadPlan) -> Self {
        Self {
            brk: plan.brk.clone(),
            mmap_arena: Arena::new(plan.mmap_arena),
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

    /// Implement `brk(addr)` per the kernel contract above.
    pub fn brk(&mut self, addr: u64) -> u64 {
        if addr >= self.base && addr <= self.max {
            self.current = addr;
        }
        // Requests outside [base, max] (including brk(0)) fail silently and
        // report the current break — exactly what the real kernel does when
        // it cannot honor a break.
        self.current
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use microvisor_abi::PAGE_SIZE;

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
}
