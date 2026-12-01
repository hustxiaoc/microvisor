//! The ELF loader: turns a static x86_64 binary into a running sandbox.
//!
//! Mirrors gVisor's [`pkg/sentry/loader`](https://github.com/google/gvisor/tree/master/pkg/sentry/loader),
//! with one structural difference: gVisor's Sentry loads the application into
//! an address space it owns, while Microvisor Stage 1 loads the program into
//! the *child process's own* address space, before the trap-all filter is
//! installed. The sequence (orchestrated by [`crate::supervisor`]) is:
//!
//! 1. parent: read the ELF file, [`plan`] the layout (pure computation);
//! 2. child: [`load`] — map segments, apply permissions, pre-map the two
//!    memory arenas (see [`crate::mem`]), build the initial stack;
//! 3. child: install the trap-all filter, hand the notification fd to the
//!    parent, close its copies;
//! 4. child: [`jump_to_entry`] — never returns.
//!
//! ## The initial stack
//!
//! A Linux process starts with a single stack containing, from low to high
//! addresses: `argc`, `argv[]`, NULL, `envp[]`, NULL, the auxiliary vector
//! (`AT_*` key/value pairs, `AT_NULL`-terminated), and the string/random data
//! the pointers refer to. glibc's `_start` parses exactly this, so our
//! synthesis must be byte-faithful. `AT_RANDOM` matters most: glibc seeds its
//! stack canary from it. We deliberately omit `AT_SYSINFO_EHDR` (no vDSO), so
//! libc falls back to real `clock_gettime` syscalls, which we then trap.
//!
//! ## Stage 1 simplifications (documented divergences)
//!
//! - Segments are first mapped RW for the copy, then `mprotect`ed to their
//!   ELF permissions; overlapping boundary pages get the last segment's
//!   permissions (standard toy-loader wart).
//! - `PT_INTERP` (dynamic linking) is rejected: static binaries only.
//! - The loader reads the ELF file in the *parent* before fork — a launcher
//!   responsibility. Sandbox-*initiated* file I/O goes through the Gofer from
//!   Stage 2 on; this read is the equivalent of `runsc` opening the binary.

use std::io;

use microvisor_abi::elf::{self, ElfImage};
use microvisor_abi::{PAGE_SIZE, page_ceil, page_floor};
use microvisor_abi::{AT_BASE, AT_CLKTCK, AT_ENTRY, AT_EXECFN, AT_EGID, AT_EUID, AT_FLAGS, AT_GID, AT_HWCAP, AT_NULL, AT_PAGESZ, AT_PHDR, AT_PHENT, AT_PHNUM, AT_RANDOM, AT_SECURE, AT_UID};

use crate::mem::{BrkTracker, Range};

/// Load base chosen for ET_DYN (static-PIE) binaries. 2 MiB-aligned to
/// satisfy any `p_align` a compiler emits; low enough to leave the mmap arena
/// and the PIE/stack regions of the loader itself far away.
pub const DYN_LOAD_BASE: u64 = 0x1000_0000;

/// The mmap arena: 256 MiB at a fixed high address, pre-mapped by the child
/// and carved up by the sentry's toy allocator (see [`crate::mem`]).
pub const MMAP_ARENA_BASE: u64 = 0x2000_0000_0000;
/// Size of the mmap arena.
pub const MMAP_ARENA_LEN: u64 = 256 * 1024 * 1024;
/// Size of the brk arena placed right after the program image.
pub const BRK_ARENA_LEN: u64 = 64 * 1024 * 1024;
/// Initial stack size (no guard page in the toy loader).
pub const STACK_LEN: u64 = 8 * 1024 * 1024;

/// `MAP_FIXED_NOREPLACE` (`asm/mman.h`): like MAP_FIXED but fails with EEXIST
/// instead of silently replacing existing mappings — we want loud failures if
/// our layout collides with the loader's own address space.
const MAP_FIXED_NOREPLACE: i32 = 0x100000;

/// One segment to map, with absolute addresses.
#[derive(Debug)]
pub struct SegmentPlan {
    /// Absolute virtual address of the segment start (page-unaligned).
    pub vaddr: u64,
    /// File offset of the segment bytes.
    pub file_off: u64,
    /// Bytes to copy from the file.
    pub filesz: u64,
    /// Bytes occupied in memory (tail beyond `filesz` stays zero = .bss).
    pub memsz: u64,
    /// Final `PROT_*` permissions, translated from `PF_*`.
    pub prot: i32,
}

/// The complete layout decision, computed by the parent before fork and
/// executed by the child. Also tells the parent how to initialize the toy
/// memory allocator, so both sides agree on the address-space map.
#[derive(Debug)]
pub struct LoadPlan {
    /// Absolute entry point (`e_entry + load_bias`).
    pub entry: u64,
    /// Segments to map and copy.
    pub segments: Vec<SegmentPlan>,
    /// Page-aligned union of all segments (the initial mapping).
    pub span: Range,
    /// `AT_PHDR` value: where the program headers live in memory, if they
    /// are covered by a PT_LOAD (they almost always are). `None` means the
    /// auxv omits AT_PHDR — glibc tolerates that for static binaries.
    pub phdr_vaddr: Option<u64>,
    /// Number of program headers (`AT_PHNUM`).
    pub phnum: u64,
    /// Break tracker: also defines the brk arena the child must pre-map.
    pub brk: BrkTracker,
    /// The mmap arena the child must pre-map.
    pub mmap_arena: Range,
}

/// Compute the layout for `image`. Pure: no I/O, no unsafe — unit-testable.
///
/// # Errors
/// `EINVAL` if the image has no PT_LOAD segments or overlaps the arenas.
pub fn plan(image: &ElfImage) -> io::Result<LoadPlan> {
    let bias = match image.elf_type {
        elf::ET_EXEC => 0,
        elf::ET_DYN => DYN_LOAD_BASE,
        // parse() already rejects other types; unreachable but explicit.
        t => return Err(io::Error::other(format!("unsupported ELF type {t}"))),
    };

    let mut segments = Vec::new();
    let mut span_start = u64::MAX;
    let mut span_end = 0u64;
    let mut phdr_vaddr = None;

    for ph in &image.phdrs {
        if ph.p_type != elf::PT_LOAD || ph.p_memsz == 0 {
            // PT_INTERP would mean dynamic linking, which Stage 1 rejects.
            if ph.p_type == 3 {
                // PT_INTERP
                return Err(io::Error::other(
                    "dynamic binaries (PT_INTERP) are not supported in Stage 1; link statically",
                ));
            }
            continue;
        }
        let vaddr = ph.p_vaddr + bias;
        let seg = SegmentPlan {
            vaddr,
            file_off: ph.p_offset,
            filesz: ph.p_filesz,
            memsz: ph.p_memsz,
            prot: elf::pf_to_prot(ph.p_flags) as i32,
        };
        span_start = span_start.min(page_floor(vaddr));
        span_end = span_end.max(page_ceil(vaddr + ph.p_memsz));

        // AT_PHDR: if the program-header table lies inside this segment's
        // file range, its in-memory address is computable.
        let ph_start = image.phoff;
        let ph_end = image.phoff + image.phdrs.len() as u64 * 56;
        if ph_start >= ph.p_offset && ph_end <= ph.p_offset + ph.p_filesz {
            phdr_vaddr = Some(vaddr + (ph_start - ph.p_offset));
        }
        segments.push(seg);
    }

    if segments.is_empty() {
        return Err(io::Error::other("ELF has no PT_LOAD segments"));
    }

    let image_end = segments.iter().map(|s| s.vaddr + s.memsz).max().unwrap();
    let brk = BrkTracker::new(image_end, BRK_ARENA_LEN);
    let mmap_arena = Range {
        start: MMAP_ARENA_BASE,
        len: MMAP_ARENA_LEN,
    };

    // The program image must not collide with either arena.
    let span = Range {
        start: span_start,
        len: span_end - span_start,
    };
    if mmap_arena.overlaps(&span) || brk.arena().overlaps(&span) {
        return Err(io::Error::other(
            "program image overlaps a Microvisor arena; relink or adjust arena constants",
        ));
    }

    Ok(LoadPlan {
        entry: image.entry + bias,
        segments,
        span,
        phdr_vaddr,
        phnum: image.phdrs.len() as u64,
        brk,
        mmap_arena,
    })
}

/// What [`load`] hands back: where to jump and with which stack.
#[derive(Debug)]
pub struct LoadedImage {
    /// Absolute entry point.
    pub entry: u64,
    /// Initial stack pointer (16-byte aligned, points at `argc`).
    pub stack_ptr: u64,
}

/// Map one anonymous private range at a fixed address, or die trying.
///
/// # Safety
/// `range` must not overlap any live mapping (we use MAP_FIXED_NOREPLACE so
/// the kernel double-checks); on success the caller owns the range.
unsafe fn map_fixed(range: Range, prot: i32) -> io::Result<()> {
    // SAFETY: forwarded to the caller; the syscall itself writes no memory
    // beyond establishing the mapping.
    let ret = unsafe {
        libc::mmap(
            range.start as *mut libc::c_void,
            range.len as usize,
            prot,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
            -1,
            0,
        )
    };
    if ret == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Execute `plan` in the *current* process: map and populate the program
/// image, pre-map the arenas, build the initial stack.
///
/// Runs in the fork child, before the filter is installed, so plain syscalls
/// are fine here.
///
/// # Safety
/// - Installs mappings at fixed addresses; the caller must guarantee this
///   process will never again run code that depends on its old address-space
///   layout assumptions beyond what `plan` avoids (the arenas and span are
///   chosen not to collide with the loader's own PIE/heap/stack).
/// - After this returns, the only valid next steps are installing the filter
///   and [`jump_to_entry`]: the process's original Rust/glibc state is still
///   mapped but must be treated as dead.
pub unsafe fn load(
    image: &ElfImage,
    plan: &LoadPlan,
    argv: &[String],
    envp: &[String],
) -> io::Result<LoadedImage> {
    // 1. The program image: one RW span, then per-segment copies + perms.
    // SAFETY: plan.span was checked against the arenas; NOREPLACE guards the rest.
    unsafe { map_fixed(plan.span, libc::PROT_READ | libc::PROT_WRITE) }?;
    for seg in &plan.segments {
        let dst = seg.vaddr as *mut u8;
        let src = image.bytes.as_ptr().wrapping_add(seg.file_off as usize);
        // SAFETY: dst is inside the span we just mapped (span was computed
        // from these very segments); src is filesz bytes inside the file
        // buffer (parse() bounds-checked p_offset + p_filesz). The ranges
        // cannot overlap: one is file bytes, the other fresh anonymous pages.
        unsafe {
            std::ptr::copy_nonoverlapping(src, dst, seg.filesz as usize);
        }
        // Apply the segment's real permissions (page-granular).
        // SAFETY: the range is within our span.
        let ret = unsafe {
            libc::mprotect(
                page_floor(seg.vaddr) as *mut libc::c_void,
                (page_ceil(seg.vaddr + seg.memsz) - page_floor(seg.vaddr)) as usize,
                seg.prot,
            )
        };
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
    }

    // 2. The two arenas backing the toy allocator.
    // SAFETY: fixed addresses checked against the span in plan().
    unsafe {
        map_fixed(plan.brk.arena(), libc::PROT_READ | libc::PROT_WRITE)?;
        map_fixed(plan.mmap_arena, libc::PROT_READ | libc::PROT_WRITE)?;
    }

    // 3. The initial stack (anywhere the kernel likes; auxv does not care).
    // SAFETY: a fresh anonymous mapping; no fixed address.
    let stack_base = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            STACK_LEN as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if stack_base == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    let stack_top = stack_base as u64 + STACK_LEN;

    // 4. Fill the stack: strings + random bytes + pointer tables.
    let stack_ptr = build_initial_stack(plan, argv, envp, stack_base as u64, stack_top)?;

    Ok(LoadedImage {
        entry: plan.entry,
        stack_ptr,
    })
}

/// Write strings, `AT_RANDOM` data, and the argc/argv/envp/auxv tables onto
/// the fresh stack, returning the final stack pointer.
fn build_initial_stack(
    plan: &LoadPlan,
    argv: &[String],
    envp: &[String],
    stack_base: u64,
    stack_top: u64,
) -> io::Result<u64> {
    // `cursor` walks downward from the top as we place data.
    let mut cursor = stack_top;

    // Copy bytes onto the stack, returning their address.
    let push_bytes = |cursor: &mut u64, data: &[u8]| -> io::Result<u64> {
        let new = cursor
            .checked_sub(data.len() as u64)
            .filter(|new| *new >= stack_base)
            .ok_or_else(|| io::Error::other("initial stack overflow"))?;
        // SAFETY: [new, cursor) is inside the freshly mapped stack and does
        // not overlap any live data (we only ever move downward).
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), new as *mut u8, data.len());
        }
        *cursor = new;
        Ok(new)
    };

    // Push a NUL-terminated C string; returns the address of its first byte.
    // The terminator is pushed first so it lands at a *lower* address than
    // the string bytes (the stack grows downward).
    let push_cstr = |cursor: &mut u64, s: &str| -> io::Result<u64> {
        push_bytes(cursor, &[0])?;
        push_bytes(cursor, s.as_bytes())
    };

    let execfn_addr = push_cstr(&mut cursor, argv.first().map(String::as_str).unwrap_or(""))?;
    let mut envp_addrs = Vec::with_capacity(envp.len());
    for s in envp {
        envp_addrs.push(push_cstr(&mut cursor, s)?);
    }
    let mut argv_addrs = Vec::with_capacity(argv.len());
    for s in argv {
        argv_addrs.push(push_cstr(&mut cursor, s)?);
    }

    // AT_RANDOM: 16 bytes of kernel randomness for the stack canary.
    let mut random = [0u8; 16];
    // SAFETY: `random` is a valid 16-byte buffer; getrandom fills it.
    let got = unsafe { libc::getrandom(random.as_mut_ptr().cast(), random.len(), 0) };
    if got != random.len() as isize {
        return Err(io::Error::last_os_error());
    }
    let random_addr = push_bytes(&mut cursor, &random)?;

    // The auxiliary vector, in (key, value) pairs. Order is irrelevant.
    let mut auxv: Vec<(u64, u64)> = vec![
        (AT_PAGESZ, PAGE_SIZE),
        (AT_PHENT, 56),
        (AT_PHNUM, plan.phnum),
        (AT_BASE, 0),           // no interpreter
        (AT_FLAGS, 0),          //
        (AT_ENTRY, plan.entry), //
        (AT_UID, unsafe { libc::getuid() } as u64),
        (AT_EUID, unsafe { libc::geteuid() } as u64),
        (AT_GID, unsafe { libc::getgid() } as u64),
        (AT_EGID, unsafe { libc::getegid() } as u64),
        (AT_HWCAP, 0),   // force generic ifunc paths (see abi docs)
        (AT_SECURE, 0),  // never setuid
        (AT_CLKTCK, 100), //
        (AT_RANDOM, random_addr),
        (AT_EXECFN, execfn_addr),
    ];
    if let Some(phdr) = plan.phdr_vaddr {
        auxv.push((AT_PHDR, phdr));
    }
    auxv.push((AT_NULL, 0));

    // Compute the table size, then align rsp down so the final stack pointer
    // (pointing at argc) is 16-byte aligned as the x86_64 ABI requires at
    // process entry. The alignment padding lands between the tables and the
    // strings, where nothing can observe it.
    let table_words = 1 + argv.len() + 1 + envp.len() + 1 + auxv.len() * 2;
    let table_bytes = (table_words * 8) as u64;
    let rsp = (cursor - table_bytes) & !0xF;
    cursor = rsp;

    // Write the tables upward from rsp. SAFETY: [rsp, rsp + table_bytes) is
    // inside the stack and above nothing we still need (strings are above).
    let mut w = cursor as *mut u64;
    let push_word = |w: &mut *mut u64, v: u64| {
        // SAFETY: caller guarantees the range; each write advances 8 bytes.
        unsafe {
            w.write(v);
            *w = w.add(1);
        }
    };
    push_word(&mut w, argv.len() as u64); // argc
    for &a in &argv_addrs {
        push_word(&mut w, a);
    }
    push_word(&mut w, 0); // argv NULL
    for &a in &envp_addrs {
        push_word(&mut w, a);
    }
    push_word(&mut w, 0); // envp NULL
    for &(k, v) in &auxv {
        push_word(&mut w, k);
        push_word(&mut w, v);
    }
    debug_assert_eq!(w as u64, rsp + table_bytes);

    Ok(rsp)
}

/// Jump to the program entry with the prepared stack. Never returns.
///
/// # Safety
/// - `stack_ptr` must point at a correctly laid-out initial stack
///   (`build_initial_stack` guarantees this).
/// - `entry` must be executable code following the x86_64 process-entry ABI.
/// - After the jump the old Rust/glibc runtime state of this process is
///   unreachable; the caller must have installed the seccomp filter and
///   closed every fd the sandbox must not keep.
pub unsafe fn jump_to_entry(entry: u64, stack_ptr: u64) -> ! {
    // SAFETY: forwarded to the caller. Register contract at process entry:
    // rsp = stack, rdx = atexit hook (0 for static binaries), everything else
    // unspecified. The `mov`+`jmp` pair touches no memory and cannot be
    // interrupted mid-way by anything that matters.
    unsafe {
        std::arch::asm!(
            "mov rsp, {stack}",
            "jmp {entry}",
            stack = in(reg) stack_ptr,
            entry = in(reg) entry,
            in("rdx") 0u64,
            options(noreturn)
        )
    }
}
