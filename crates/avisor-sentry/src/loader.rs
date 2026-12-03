//! The ELF loader: turns an x86_64 ELF and its optional interpreter into a
//! running sandbox.
//!
//! Mirrors gVisor's [`pkg/sentry/loader`](https://github.com/google/gvisor/tree/master/pkg/sentry/loader),
//! with one structural difference: gVisor's Sentry loads the application into
//! an address space it owns, while Avisor Stage 1 loads the program into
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
//! - Stage 6 loads `PT_INTERP` at a fixed bias. The interpreter then maps
//!   shared libraries through the virtual file-backed `mmap(2)` path.
//! - The loader reads the ELF file in the *parent* before fork — a launcher
//!   responsibility. Sandbox-*initiated* file I/O goes through the Gofer from
//!   Stage 2 on; this read is the equivalent of `runsc` opening the binary.

use std::io;

use avisor_abi::elf::{self, ElfImage};
use avisor_abi::{PAGE_SIZE, page_ceil, page_floor};
use avisor_abi::{AT_BASE, AT_CLKTCK, AT_ENTRY, AT_EXECFN, AT_EGID, AT_EUID, AT_FLAGS, AT_GID, AT_HWCAP, AT_NULL, AT_PAGESZ, AT_PHDR, AT_PHENT, AT_PHNUM, AT_RANDOM, AT_SECURE, AT_UID};

use crate::mem::{BrkTracker, Range};

/// Load base chosen for ET_DYN (static-PIE) binaries. 2 MiB-aligned to
/// satisfy any `p_align` a compiler emits; low enough to leave the mmap arena
/// and the PIE/stack regions of the loader itself far away.
pub const DYN_LOAD_BASE: u64 = 0x1000_0000;
/// Load bias for the ELF interpreter. It is deliberately separate from the
/// main PIE bias so their `PT_LOAD` spans cannot collide.
pub const INTERP_LOAD_BASE: u64 = 0x2000_0000;

/// The mmap arena: 4 GiB at a fixed high address, pre-mapped sparsely by the
/// child and carved up by the Sentry's toy allocator (see [`crate::mem`]).
///
/// Modern language runtimes reserve large `PROT_NONE|MAP_NORESERVE` regions:
/// V8 alone requests 256 MiB table subspaces and a 512 MiB code range during
/// startup. The arena therefore represents virtual-address capacity, not
/// committed physical memory; [`map_fixed`] applies `MAP_NORESERVE`.
pub const MMAP_ARENA_BASE: u64 = 0x2000_0000_0000;
/// Size of the mmap arena.
pub const MMAP_ARENA_LEN: u64 = 4 * 1024 * 1024 * 1024;
/// The shared arena (Stage 11): 256 MiB pre-mapped `MAP_SHARED` at spawn so
/// every sandbox process sees the SAME physical pages at the same address —
/// the coherence domain for `MAP_SHARED` mappings and the page cache.
pub const SHARED_ARENA_BASE: u64 = 0x2100_0000_0000;
/// Where the vDSO image maps (Stage 18): a fixed hole between the shared
/// arena and the exec staging region, stable across exec so glibc's cached
/// `AT_SYSINFO_EHDR` stays valid.
pub const VDSO_BASE: u64 = 0x2200_0000_0000;
/// Size of the shared arena.
pub const SHARED_ARENA_LEN: u64 = 256 * 1024 * 1024;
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
    /// File bytes copied to `vaddr`; owning them lets one load plan combine
    /// segments from the main executable and its interpreter.
    pub data: Vec<u8>,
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
    /// Entry point that receives control: the interpreter for dynamic
    /// binaries, otherwise the executable's own entry.
    pub entry: u64,
    /// Executable entry reported through `AT_ENTRY`.
    pub program_entry: u64,
    /// Interpreter load bias reported through `AT_BASE`, or zero.
    pub interpreter_base: u64,
    /// Guest-absolute interpreter path from `PT_INTERP`, if present.
    pub interpreter_path: Option<String>,
    /// Segments to map and copy.
    pub segments: Vec<SegmentPlan>,
    /// Page-aligned union of all segments (the initial mapping).
    pub span: Range,
    /// Independently mapped image spans. A dynamic executable has two: the
    /// main ELF and its interpreter. Mapping a span rather than each segment
    /// preserves bytes where adjacent ELF segments share a boundary page.
    pub image_spans: Vec<Range>,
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
    /// Where the vDSO's ELF header lives (Stage 18), published to the guest
    /// as `AT_SYSINFO_EHDR`. `None` when the build has no vDSO blob.
    pub vdso_base: Option<u64>,
}

/// Compute the layout for `image`. Pure: no I/O, no unsafe — unit-testable.
///
/// # Errors
/// `EINVAL` if the image has no PT_LOAD segments or overlaps the arenas.
pub fn plan(image: &ElfImage) -> io::Result<LoadPlan> {
    let mut plan = plan_at(image, DYN_LOAD_BASE)?;
    attach_vdso(&mut plan);
    Ok(plan)
}

/// Map the Stage 18 vDSO into the plan: its segments join the image spans
/// (so `load` and the exec trampoline map it with no special casing), the
/// writable segment's vvar template is patched with a fresh TSC
/// calibration, and `AT_SYSINFO_EHDR` will point at [`VDSO_BASE`]. A blob
/// that is absent, unparsable, or missing its vvar magic simply leaves
/// `vdso_base` unset — clock reads then keep trapping, the pre-vDSO
/// behavior.
fn attach_vdso(plan: &mut LoadPlan) {
    let Some(image) = crate::vdso::image() else { return };
    let Some(hz) = crate::vdso::tsc_hz() else { return };
    let Ok(vdso) = plan_at(image, VDSO_BASE) else { return };
    // The vDSO must not collide with the program image (it is checked
    // against the arenas inside plan_at already).
    if plan.image_spans.iter().any(|s| s.overlaps(&vdso.span)) {
        crate::trace!("vDSO span overlaps the program image; disabled for this plan");
        return;
    }
    let mut segments = vdso.segments;
    // Patch the vvar template in the writable segment's file bytes.
    let Some(data_seg) = segments
        .iter_mut()
        .find(|s| s.prot & libc::PROT_WRITE != 0)
    else {
        return;
    };
    if !crate::vdso::patch_vvar(&mut data_seg.data, hz) {
        crate::trace!("vDSO blob has no vvar magic; disabled for this plan");
        return;
    }
    // AT_SYSINFO_EHDR must be the address of the ELF header, which lives
    // at the start of the first PT_LOAD's file image — not the bias: the
    // blob links its first segment at a nonzero vaddr (see build.rs).
    let Some(ehdr_addr) = segments.iter().map(|s| s.vaddr).min() else {
        return;
    };
    plan.segments.extend(segments);
    plan.image_spans.push(vdso.span);
    plan.vdso_base = Some(ehdr_addr);
}

/// Compute a load plan using `dyn_base` as the bias for an `ET_DYN` image.
///
/// This is used for the interpreter, which must not share the main PIE's
/// address range.
fn plan_at(image: &ElfImage, dyn_base: u64) -> io::Result<LoadPlan> {
    let bias = match image.elf_type {
        elf::ET_EXEC => 0,
        elf::ET_DYN => dyn_base,
        // parse() already rejects other types; unreachable but explicit.
        t => return Err(io::Error::other(format!("unsupported ELF type {t}"))),
    };

    let mut segments = Vec::new();
    let mut span_start = u64::MAX;
    let mut span_end = 0u64;
    let mut phdr_vaddr = None;

    for ph in &image.phdrs {
        if ph.p_type != elf::PT_LOAD || ph.p_memsz == 0 {
            continue;
        }
        let vaddr = ph.p_vaddr + bias;
        let seg = SegmentPlan {
            vaddr,
            data: image.bytes[ph.p_offset as usize..(ph.p_offset + ph.p_filesz) as usize].to_vec(),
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
            "program image overlaps a Avisor arena; relink or adjust arena constants",
        ));
    }
    let shared_arena = Range {
        start: SHARED_ARENA_BASE,
        len: SHARED_ARENA_LEN,
    };
    if shared_arena.overlaps(&span) {
        return Err(io::Error::other(
            "program image overlaps the shared arena; relink or adjust arena constants",
        ));
    }

    Ok(LoadPlan {
        entry: image.entry + bias,
        program_entry: image.entry + bias,
        interpreter_base: 0,
        interpreter_path: image
            .interpreter()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
            .map(str::to_owned),
        segments,
        span,
        image_spans: vec![span],
        phdr_vaddr,
        phnum: image.phdrs.len() as u64,
        brk,
        mmap_arena,
        vdso_base: None,
    })
}

/// Add a parsed ELF interpreter to an executable plan.
///
/// Linux starts a dynamic executable at the interpreter's entry while
/// preserving the executable's entry in `AT_ENTRY` and publishing the
/// interpreter bias in `AT_BASE` (`man 5 elf`, `man 3 getauxval`).
///
/// # Errors
/// Returns `EINVAL` if the interpreter is not `ET_DYN` or overlaps the main
/// image or either pre-mapped memory arena.
pub fn attach_interpreter(plan: &mut LoadPlan, interpreter: &ElfImage) -> io::Result<()> {
    if interpreter.elf_type != elf::ET_DYN {
        return Err(io::Error::other("ELF interpreter must be ET_DYN"));
    }
    let interpreter_plan = plan_at(interpreter, INTERP_LOAD_BASE)?;
    if interpreter_plan.span.overlaps(&plan.span)
        || interpreter_plan.span.overlaps(&plan.brk.arena())
        || interpreter_plan.span.overlaps(&plan.mmap_arena)
    {
        return Err(io::Error::other("ELF interpreter overlaps the executable or a Avisor arena"));
    }
    plan.entry = interpreter_plan.entry;
    plan.interpreter_base = INTERP_LOAD_BASE;
    plan.segments.extend(interpreter_plan.segments);
    plan.image_spans.extend(interpreter_plan.image_spans);
    Ok(())
}

/// What [`load`] hands back: where to jump and with which stack.
#[derive(Debug)]
pub struct LoadedImage {
    /// Absolute entry point.
    pub entry: u64,
    /// Initial stack pointer (16-byte aligned, points at `argc`).
    pub stack_ptr: u64,
}

/// Map one anonymous range at a fixed address, or die trying. `shared`
/// selects MAP_SHARED (the Stage 11 shared arena: one physical object for
/// the whole sandbox) over MAP_PRIVATE.
///
/// # Safety
/// `range` must not overlap any live mapping (we use MAP_FIXED_NOREPLACE so
/// the kernel double-checks); on success the caller owns the range.
unsafe fn map_fixed(
    range: Range,
    prot: i32,
    shared: bool,
    no_reserve: bool,
) -> io::Result<()> {
    let mut flags = if shared {
        libc::MAP_SHARED | libc::MAP_ANONYMOUS | MAP_FIXED_NOREPLACE
    } else {
        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | MAP_FIXED_NOREPLACE
    };
    if no_reserve {
        // A large private arena is address-space capacity. Reserving swap for
        // untouched V8 subspaces would defeat MAP_NORESERVE semantics and can
        // make startup fail on hosts with strict overcommit accounting.
        flags |= libc::MAP_NORESERVE;
    }
    // SAFETY: forwarded to the caller; the syscall itself writes no memory
    // beyond establishing the mapping.
    let ret = unsafe {
        libc::mmap(
            range.start as *mut libc::c_void,
            range.len as usize,
            prot,
            flags,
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
    plan: &LoadPlan,
    argv: &[String],
    envp: &[String],
) -> io::Result<LoadedImage> {
    // 1. The executable and optional interpreter images: one RW span per
    // ELF, then per-segment copies + permissions.
    for span in &plan.image_spans {
        // SAFETY: every span was checked against the arenas and the other
        // image; NOREPLACE guards the loader's remaining address space.
        unsafe { map_fixed(*span, libc::PROT_READ | libc::PROT_WRITE, false, false) }?;
    }
    for seg in &plan.segments {
        let dst = seg.vaddr as *mut u8;
        let src = seg.data.as_ptr();
        // SAFETY: dst is inside the span we just mapped (span was computed
        // from these very segments); src is filesz bytes inside the file
        // buffer (parse() bounds-checked p_offset + p_filesz). The ranges
        // cannot overlap: one is file bytes, the other fresh anonymous pages.
        unsafe {
            std::ptr::copy_nonoverlapping(src, dst, seg.data.len());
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
        map_fixed(
            plan.brk.arena(),
            libc::PROT_READ | libc::PROT_WRITE,
            false,
            false,
        )?;
        map_fixed(
            plan.mmap_arena,
            libc::PROT_READ | libc::PROT_WRITE,
            false,
            true,
        )?;
        // The shared arena (Stage 11): one MAP_SHARED object for the whole
        // sandbox — fork children inherit the same physical pages, and exec
        // leaves it alone (it is not part of the load plan).
        map_fixed(
            Range { start: SHARED_ARENA_BASE, len: SHARED_ARENA_LEN },
            libc::PROT_READ | libc::PROT_WRITE,
            true,
            false,
        )?;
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
    let image = build_stack_image(plan, argv, envp)?;
    // Align the image base down: rsp (= base + rsp_off) must be 16-byte
    // aligned at process entry.
    let base = (stack_top - image.blob.len() as u64) & !0xF;
    if base < stack_base {
        return Err(io::Error::other("initial stack overflow"));
    }
    // SAFETY: [base, base + blob.len()) lies inside the mapped stack; the
    // pointers are relocated from the planned base 0 to `base`.
    unsafe {
        std::ptr::copy_nonoverlapping(image.blob.as_ptr(), base as *mut u8, image.blob.len());
        for r in &image.relocs {
            let slot = (base + r) as *mut u64;
            *slot += base;
        }
    }
    Ok(base + image.rsp_off)
}

/// The initial stack synthesized as a **relocatable image** (Stage 4): a
/// byte blob whose word 0 is `argc` (so the final rsp is `base + rsp_off`),
/// with every pointer expressed as an offset from the blob start (planned
/// base 0). `relocs` lists the byte offsets of the pointer words; the loader
/// and the exec trampoline each copy the blob to their real stack base and
/// add it to every relocation slot.
///
/// Layout: `[argc, argv…, NULL, envp…, NULL, auxv…, pad16][execfn, envp
/// strings…, argv strings…, AT_RANDOM bytes]`.
pub struct StackImage {
    /// The blob, word 0 = argc.
    pub blob: Vec<u8>,
    /// Byte offsets (within the blob) of every pointer word.
    pub relocs: Vec<u64>,
    /// rsp offset within the blob (0 — the blob starts at argc).
    pub rsp_off: u64,
}

/// Build the relocatable initial stack image. Shared by the spawn loader and
/// the exec trampoline so both synthesize byte-identical auxv.
pub fn build_stack_image(plan: &LoadPlan, argv: &[String], envp: &[String]) -> io::Result<StackImage> {
    // AT_RANDOM: 16 bytes of kernel randomness for the stack canary.
    let mut random = [0u8; 16];
    // SAFETY: `random` is a valid 16-byte buffer; getrandom fills it.
    let got = unsafe { libc::getrandom(random.as_mut_ptr().cast(), random.len(), 0) };
    if got != random.len() as isize {
        return Err(io::Error::last_os_error());
    }

    // The auxiliary vector, in (key, value) pairs. Values that point INTO
    // the stack image get recorded as relocations; image addresses (entry,
    // phdr) are absolute and do not.
    let mut relocs: Vec<u64> = Vec::new();
    let mut auxv: Vec<(u64, u64, bool)> = vec![
        (AT_PAGESZ, PAGE_SIZE, false),
        (AT_PHENT, 56, false),
        (AT_PHNUM, plan.phnum, false),
        (AT_BASE, plan.interpreter_base, false),
        (AT_FLAGS, 0, false),
        (AT_ENTRY, plan.program_entry, false),
        (AT_UID, unsafe { libc::getuid() } as u64, false),
        (AT_EUID, unsafe { libc::geteuid() } as u64, false),
        (AT_GID, unsafe { libc::getgid() } as u64, false),
        (AT_EGID, unsafe { libc::getegid() } as u64, false),
        (AT_HWCAP, 0, false),
        (AT_SECURE, 0, false),
        (AT_CLKTCK, 100, false),
        // Relocated at load: AT_RANDOM/AT_EXECFN point into the blob.
        (AT_RANDOM, 0, true),
        (AT_EXECFN, 0, true),
    ];
    if let Some(phdr) = plan.phdr_vaddr {
        auxv.push((AT_PHDR, phdr, false));
    }
    if let Some(base) = plan.vdso_base {
        // Stage 18: glibc resolves __vdso_clock_gettime & co. from here.
        auxv.push((avisor_abi::AT_SYSINFO_EHDR, base, false));
    }
    auxv.push((AT_NULL, 0, false));

    // The table size, padded so the blob's string area starts 16-aligned.
    let table_words = 1 + argv.len() + 1 + envp.len() + 1 + auxv.len() * 2;
    let tables_len = ((table_words * 8) + 15) & !15;

    // Strings area: execfn, envp strings, argv strings, then the random
    // bytes. Each pointer's planned value = its offset within the blob.
    let mut blob: Vec<u8> = Vec::with_capacity(tables_len as usize + 4096);

    // Reserve the table area (filled by indexed writes below).
    blob.resize(tables_len as usize, 0);

    let put_word = |blob: &mut Vec<u8>, word_idx: u64, v: u64| {
        let off = word_idx * 8;
        blob[off as usize..off as usize + 8].copy_from_slice(&v.to_le_bytes());
    };

    // Strings.
    let execfn = argv.first().map(String::as_str).unwrap_or("");
    let push_cstr = |blob: &mut Vec<u8>, s: &str| -> u64 {
        let off = blob.len() as u64;
        blob.extend_from_slice(s.as_bytes());
        blob.push(0);
        off
    };
    let execfn_off = push_cstr(&mut blob, execfn);
    let mut envp_offs = Vec::with_capacity(envp.len());
    for s in envp {
        envp_offs.push(push_cstr(&mut blob, s));
    }
    let mut argv_offs = Vec::with_capacity(argv.len());
    for s in argv {
        argv_offs.push(push_cstr(&mut blob, s));
    }
    let random_off = blob.len() as u64;
    blob.extend_from_slice(&random);

    // Tables.
    let mut w = 0u64; // word index within the blob
    put_word(&mut blob, w, argv.len() as u64);
    w += 1;
    for &off in &argv_offs {
        // The reloc slot is the pointer WORD's own offset (8-aligned); its
        // planned value is the string offset (rebased by +base at load).
        relocs.push(w * 8);
        put_word(&mut blob, w, off);
        w += 1;
    }
    put_word(&mut blob, w, 0);
    w += 1;
    for &off in &envp_offs {
        relocs.push(w * 8);
        put_word(&mut blob, w, off);
        w += 1;
    }
    put_word(&mut blob, w, 0);
    w += 1;
    for &(key, mut value, reloc) in &auxv {
        if key == AT_RANDOM {
            value = random_off;
        } else if key == AT_EXECFN {
            value = execfn_off;
        }
        put_word(&mut blob, w, key);
        put_word(&mut blob, w + 1, value);
        if reloc {
            relocs.push((w + 1) * 8);
        }
        w += 2;
    }

    Ok(StackImage {
        blob,
        relocs,
        rsp_off: 0,
    })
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
