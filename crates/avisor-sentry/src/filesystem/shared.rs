//! The shared arena and page cache (Stage 11): coherent `MAP_SHARED` mmap.
//!
//! **Native mechanism.** A `MAP_SHARED` file mapping is backed by the page
//! cache: every mapper of the same file pages sees the same physical
//! memory, and dirty pages are written back by `msync`, `munmap`, and
//! kernel writeback. Demand paging means the file is read on first touch.
//!
//! **Why we cannot demand-page.** seccomp-notify cannot inject page faults
//! into the guest (userfaultfd is out of scope), so there is no fault
//! handler to fill pages on touch. Stage 6 answered with eager snapshots —
//! coherent never. Stage 11 answers with an *eager page cache*: the file is
//! copied in at mmap time, but into a **shared arena** — one `MAP_SHARED`
//! anonymous object pre-mapped at spawn (see `loader::SHARED_ARENA_BASE`)
//! so every sandbox process sees the same physical pages at the same
//! address — with write-back on `msync`/`munmap`/exit. Coherence across
//! processes is exact (one physical copy); coherence with the file is at
//! sync points, which is the honest version without a fault mechanism.
//!
//! **The cache.** Keyed by `(dev, ino, offset, len)`: two mmaps of the same
//! extent share one arena range (refcounted). Overlapping-but-not-identical
//! extents get separate copies — a documented incoherence window (a real
//! page cache works per page; we work per extent). Write-back re-opens the
//! file by path (`FdEntry::File` carries it) because the guest's fid may be
//! closed by sync time.
//!
//! **fork and exit.** A fork child inherits the mappings (the shared arena
//! is `MAP_SHARED`, so the pages are already shared) and the process's
//! cache references; `exit_group` releases them (write-back + refcount--).

use std::collections::HashMap;

use avisor_abi::errno;

use crate::handlers::{errno_of, Kernel};
use crate::loader::{SHARED_ARENA_BASE, SHARED_ARENA_LEN};
use crate::mem::{Arena, Backing, Range};
use crate::seccomp::Response;
use crate::task::Task;
use crate::trace;

/// Identifies one cached file extent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CacheKey {
    /// `st_dev` of the file.
    pub dev: u64,
    /// `st_ino` of the file.
    pub ino: u64,
    /// File offset of the extent (page-aligned).
    pub offset: u64,
    /// Extent length (page-aligned).
    pub len: u64,
}

/// One cached extent.
#[derive(Debug)]
pub struct CacheEntry {
    /// The shared-arena range backing it.
    pub range: Range,
    /// Live mappings referencing it (fork children count).
    pub refs: usize,
    /// Root-relative path for write-back.
    pub path: String,
    /// Whether write-back is needed (a writable mapping exists).
    pub writable: bool,
}

/// The sandbox-global shared state: the arena free list plus the page cache.
pub struct SharedState {
    /// Global allocator over the shared arena (per-process allocators would
    /// hand the same physical range to two processes).
    pub arena: Arena,
    /// The page cache.
    pub cache: HashMap<CacheKey, CacheEntry>,
}

impl SharedState {
    /// An empty state over the whole shared arena.
    pub fn new() -> Self {
        Self {
            arena: Arena::new(Range {
                start: SHARED_ARENA_BASE,
                len: SHARED_ARENA_LEN,
            }),
            cache: HashMap::new(),
        }
    }
}

impl Default for SharedState {
    fn default() -> Self {
        Self::new()
    }
}

/// Read a u64 field of a raw x86_64 `struct stat`.
fn stat_u64(stat: &[u8], off: usize) -> u64 {
    stat.get(off..off + 8)
        .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
        .unwrap_or(0)
}

/// `MAP_SHARED` file mmap: cache lookup or copy-in, then mprotect in the
/// caller. Returns the mapping address (via the trampoline's EINTR path).
pub async fn mmap_shared_file(
    k: &Kernel,
    t: &Task,
    fid: u32,
    path: &str,
    offset: u64,
    len: u64,
    prot: u32,
) -> Response {
    // The file's identity for the cache key.
    let stat = match k.gofer.lock().await.getattr_fid(fid).await {
        Ok(s) => s,
        Err(e) => return Response::ReturnErrno(errno_of(&e)),
    };
    let key = CacheKey {
        dev: stat_u64(&stat, 0),
        ino: stat_u64(&stat, 8),
        offset,
        len,
    };
    let writable = prot & avisor_abi::PROT_WRITE != 0;

    // Cache hit: share the existing range.
    let hit = {
        let mut shared = k.shared.lock().unwrap();
        shared.cache.get_mut(&key).map(|entry| {
            entry.refs += 1;
            entry.writable |= writable;
            entry.range
        })
    };
    if let Some(range) = hit {
        t.proc_.shared_refs.lock().unwrap().push(key);
        trace!("page cache hit: {path} @{offset:#x}+{len:#x} -> {:#x}", range.start);
        let response = crate::exec::stage_mprotect(t, range.start, range.len, prot).await;
        if response.is_staged() {
            // The page cache range is a shared-arena VMA of this process.
            t.proc_.mem.lock().unwrap().map(
                range,
                prot,
                Backing::File {
                    path: path.to_string(),
                    offset,
                    shared: true,
                },
            );
        }
        return response;
    }

    // Miss: allocate a shared-arena range and copy the file in.
    let range = {
        let mut shared = k.shared.lock().unwrap();
        match shared.arena.alloc(len) {
            Some(start) => Range { start, len },
            None => return Response::ReturnErrno(errno::ENOMEM),
        }
    };
    // Read the file through the Gofer. The child-side trusted trampoline
    // copies it into the shared pages because a reused extent may still be
    // read-only in that process from its previous mapping.
    let mut data = Vec::with_capacity(len as usize);
    let mut cursor = 0u64;
    while cursor < len {
        let count = (len - cursor).min(1024 * 1024) as u32;
        match k.gofer.lock().await.read(fid, offset + cursor, count).await {
            Ok(chunk) => {
                let n = chunk.len() as u64;
                data.extend_from_slice(&chunk);
                cursor += n;
                if n == 0 {
                    break;
                }
            }
            Err(e) => {
                k.shared.lock().unwrap().arena.free(range);
                return Response::ReturnErrno(errno_of(&e));
            }
        }
    }
    {
        let mut shared = k.shared.lock().unwrap();
        shared.cache.insert(
            key,
            CacheEntry {
                range,
                refs: 1,
                path: path.to_string(),
                writable,
            },
        );
    }
    t.proc_.shared_refs.lock().unwrap().push(key);
    trace!("page cache insert: {path} @{offset:#x}+{len:#x} -> {:#x}", range.start);
    let response =
        crate::exec::stage_shared_file_mmap(t, range.start, range.len, prot, &data).await;
    if response.is_staged() {
        t.proc_.mem.lock().unwrap().map(
            range,
            prot,
            Backing::File {
                path: path.to_string(),
                offset,
                shared: true,
            },
        );
    }
    response
}

/// Write one cached extent back to its file (best effort; the file may be
/// gone — then the dirty pages die with the arena, like a real eviction
/// under memory pressure would lose them).
async fn write_back(k: &Kernel, t: &Task, key: &CacheKey, entry: &CacheEntry) {
    if !entry.writable {
        return;
    }
    let data = match crate::child_mem::read(t.mem_pid(), entry.range.start, entry.range.len) {
        Ok(d) => d,
        Err(_) => return,
    };
    let mut gofer = k.gofer.lock().await;
    let Ok((fid, _)) = gofer.lopen(&entry.path, libc::O_WRONLY as u32, 0).await else {
        trace!("write-back: {} is gone; dropping {} dirty bytes", entry.path, data.len());
        return;
    };
    let mut cursor = 0u64;
    while cursor < data.len() as u64 {
        let end = (cursor + 1024 * 1024).min(data.len() as u64) as usize;
        match gofer.write(fid, key.offset + cursor, &data[cursor as usize..end]).await {
            Ok(n) if n > 0 => cursor += n as u64,
            _ => break,
        }
    }
    let _ = gofer.clunk(fid).await;
    trace!("write-back: {} @{:#x}+{} bytes", entry.path, key.offset, cursor);
}

/// `msync(addr, len, flags)` on shared-arena ranges: write back every
/// cached extent overlapping the range. Other ranges are a no-op success
/// (anonymous shared memory has nothing to flush).
pub async fn msync(k: &Kernel, t: &Task, addr: u64, len: u64) -> Response {
    let end = addr.saturating_add(len);
    let hits: Vec<(CacheKey, Range, String, bool)> = {
        let shared = k.shared.lock().unwrap();
        shared
            .cache
            .iter()
            .filter(|(_, e)| e.range.start < end && addr < e.range.end())
            .map(|(key, e)| (*key, e.range, e.path.clone(), e.writable))
            .collect()
    };
    for (key, range, path, writable) in hits {
        let entry = CacheEntry { range, refs: 0, path, writable };
        write_back(k, t, &key, &entry).await;
    }
    Response::ReturnValue(0)
}

/// Release one reference to a cached extent (munmap/exit): write-back and,
/// at zero refs, free the range and drop the entry.
pub async fn release(k: &Kernel, t: &Task, key: &CacheKey) {
    let freed = {
        let mut shared = k.shared.lock().unwrap();
        let Some(entry) = shared.cache.get_mut(key) else {
            return;
        };
        entry.refs = entry.refs.saturating_sub(1);
        if entry.refs == 0 {
            let entry = shared.cache.remove(key).unwrap();
            shared.arena.free(entry.range);
            Some(entry)
        } else {
            None
        }
    };
    if let Some(entry) = freed {
        write_back(k, t, key, &entry).await;
    }
}

/// `munmap` on a shared-arena range: release the exact cached extent, or
/// free a plain shared-anon range. Partial unmaps of cached extents leave
/// the extent cached (documented).
pub async fn munmap(k: &Kernel, t: &Task, addr: u64, len: u64) -> Response {
    let key = {
        let shared = k.shared.lock().unwrap();
        shared
            .cache
            .iter()
            .find(|(_, e)| e.range.start == addr && e.range.len == len)
            .map(|(key, _)| *key)
    };
    let range = Range { start: addr, len };
    if let Some(key) = key {
        release(k, t, &key).await;
        // Drop the process's reference to it and its VMA record.
        t.proc_.shared_refs.lock().unwrap().retain(|k2| k2 != &key);
        t.proc_.mem.lock().unwrap().unmap(range);
        return Response::ReturnValue(0);
    }
    // Plain shared-anonymous range: free it in the global allocator.
    let mut shared = k.shared.lock().unwrap();
    if shared.arena.is_allocated(&range) {
        shared.arena.free(range);
        drop(shared);
        t.proc_.mem.lock().unwrap().unmap(range);
        return Response::ReturnValue(0);
    }
    Response::ReturnErrno(errno::EINVAL)
}

/// `exit_group`: release every cached extent the process references.
pub async fn release_all(k: &Kernel, t: &Task) {
    let keys = std::mem::take(&mut *t.proc_.shared_refs.lock().unwrap());
    for key in keys {
        release(k, t, &key).await;
    }
}

/// `fork`: the child inherits the parent's cached-extent references (the
/// shared arena's pages are already shared); bump every refcount.
pub fn inherit(k: &Kernel, parent: &Task) -> Vec<CacheKey> {
    let keys = parent.proc_.shared_refs.lock().unwrap().clone();
    {
        let mut shared = k.shared.lock().unwrap();
        for key in &keys {
            if let Some(entry) = shared.cache.get_mut(key) {
                entry.refs += 1;
            }
        }
    }
    keys
}

/// Is `addr` inside the shared arena? (The dispatch uses this to route
/// munmap/msync.)
pub fn contains(addr: u64, len: u64) -> bool {
    let arena = Range { start: SHARED_ARENA_BASE, len: SHARED_ARENA_LEN };
    arena.contains(&Range { start: addr, len })
}

/// Shared-arena mmap for anonymous mappings: allocate a global range and
/// mprotect in the caller.
pub async fn mmap_shared_anon(k: &Kernel, t: &Task, len: u64, prot: u32) -> Response {
    let range = {
        let mut shared = k.shared.lock().unwrap();
        match shared.arena.alloc(len) {
            Some(start) => Range { start, len },
            None => return Response::ReturnErrno(errno::ENOMEM),
        }
    };
    let response = crate::exec::stage_mprotect(t, range.start, range.len, prot).await;
    if response.is_staged() {
        t.proc_
            .mem
            .lock()
            .unwrap()
            .map(range, prot, Backing::SharedAnonymous);
    }
    response
}
