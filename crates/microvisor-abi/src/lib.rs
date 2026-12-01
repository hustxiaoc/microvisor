//! Linux x86_64 ABI definitions shared by all Microvisor crates.
//!
//! This crate is the "vocabulary" of the sandbox boundary: syscall numbers,
//! ELF structures, auxiliary-vector keys, and the memory-flag constants that
//! appear in syscall arguments. Everything here is transcribed from the
//! kernel headers (`asm/unistd_64.h`, `linux/elf.h`, `uapi/linux/auxvec.h`,
//! `asm/mman.h`) — see each item's doc comment for its source.
//!
//! gVisor keeps the equivalent definitions in
//! [`pkg/abi/linux`](https://github.com/google/gvisor/tree/master/pkg/abi/linux).
//! Like that package, this crate contains no logic beyond parsing and
//! constant definitions, and performs no I/O and no unsafe operations, so it
//! can be unit-tested exhaustively.

#![forbid(unsafe_code)]

pub mod elf;
pub mod errno;
pub mod p9;
pub mod poll;
pub mod signal;
pub mod socket;
pub mod syscall;

/// Page size on x86_64 Linux. The kernel guarantees 4096 for the base page;
/// huge pages exist but are irrelevant to Stage 1's toy allocator.
/// (`asm/page_types.h`: `PAGE_SIZE` for the 4-level paging default)
pub const PAGE_SIZE: u64 = 4096;

/// Round `addr` down to a page boundary.
pub const fn page_floor(addr: u64) -> u64 {
    addr & !(PAGE_SIZE - 1)
}

/// Round `addr` up to a page boundary. Panics (in debug) on overflow; all
/// callers pass addresses well below `u64::MAX - PAGE_SIZE`.
pub const fn page_ceil(addr: u64) -> u64 {
    page_floor(addr.wrapping_add(PAGE_SIZE - 1))
}

// ---------------------------------------------------------------------------
// Memory-protection and mapping flags (`asm-generic/mman-common.h`)
// ---------------------------------------------------------------------------
// These appear as `prot` / `flags` arguments to the mmap/mprotect handlers.

/// `PROT_NONE`: pages may not be accessed.
pub const PROT_NONE: u32 = 0;
/// `PROT_READ`: pages may be read.
pub const PROT_READ: u32 = 1;
/// `PROT_WRITE`: pages may be written.
pub const PROT_WRITE: u32 = 2;
/// `PROT_EXEC`: pages may be executed.
pub const PROT_EXEC: u32 = 4;

/// `MAP_SHARED`: changes are visible to other mappings of the same object.
pub const MAP_SHARED: u32 = 0x01;
/// `MAP_PRIVATE`: copy-on-write mapping.
pub const MAP_PRIVATE: u32 = 0x02;
/// `MAP_FIXED`: interpret the address argument exactly; replace existing
/// mappings in the range. Our toy allocator only honors this inside its arena.
pub const MAP_FIXED: u32 = 0x10;
/// `MAP_ANONYMOUS`: no backing file; `fd` is ignored and must be -1.
pub const MAP_ANONYMOUS: u32 = 0x20;

// ---------------------------------------------------------------------------
// Auxiliary vector (`uapi/linux/auxvec.h`)
// ---------------------------------------------------------------------------
// The auxv is the kernel→program channel of last resort: after argv and envp
// on the initial stack, an array of (key, value) u64 pairs terminated by
// AT_NULL. glibc's startup reads several of these, so our loader must
// synthesize a faithful set.

/// End-of-vector marker.
pub const AT_NULL: u64 = 0;
/// Path of the executable, as a string pointer.
pub const AT_EXECFN: u64 = 31;
/// Hardware capabilities (x86_64: feature bitmask). We report 0 so glibc's
/// ifunc resolver picks the generic code paths — always correct, sometimes
/// slower. (The real kernel fills this from CPUID.)
pub const AT_HWCAP: u64 = 16;
/// Page size.
pub const AT_PAGESZ: u64 = 6;
/// Address of the program headers in memory (see loader for how we compute it).
pub const AT_PHDR: u64 = 3;
/// Size of one program header entry (`sizeof(Elf64_Phdr)` = 56).
pub const AT_PHENT: u64 = 4;
/// Number of program header entries.
pub const AT_PHNUM: u64 = 5;
/// Base address of the interpreter (ld.so). 0 for static binaries, which is
/// all Stage 1 supports.
pub const AT_BASE: u64 = 7;
/// Flags (unused, always 0).
pub const AT_FLAGS: u64 = 8;
/// Entry point of the program.
pub const AT_ENTRY: u64 = 9;
/// Real/effective uid and gid of the process.
pub const AT_UID: u64 = 11;
pub const AT_EUID: u64 = 12;
pub const AT_GID: u64 = 13;
pub const AT_EGID: u64 = 14;
/// 1 if the process was started setuid/setgid. We always report 0: Microvisor
/// never runs a sandbox setuid (`no_new_privs` is set before filtering).
pub const AT_SECURE: u64 = 23;
/// Pointer to 16 bytes of random data. glibc seeds its stack canary and
/// pointer guard from this — omitting it would not crash but would weaken the
/// sandboxed program, so the loader fills it from `getrandom(2)`.
pub const AT_RANDOM: u64 = 25;
/// Clock ticks per second for `times(2)`; 100 is the universal Linux value.
pub const AT_CLKTCK: u64 = 17;
/// Address of the vDSO image. We deliberately omit it (value absent = the key
/// is not emitted): without it, libc falls back to real `clock_gettime` syscalls,
/// which we trap and CONTINUE. gVisor ships its own vDSO; that is future work.
pub const AT_SYSINFO_EHDR: u64 = 33;

// ---------------------------------------------------------------------------
// `*at(2)` flags (`uapi/linux/fcntl.h`)
// ---------------------------------------------------------------------------

/// `AT_FDCWD`: "the current working directory" as a dirfd value.
pub const AT_FDCWD: i32 = -100;
/// `AT_SYMLINK_NOFOLLOW`: stat the link itself, not its target.
pub const AT_SYMLINK_NOFOLLOW: u32 = 0x100;
/// `AT_REMOVEDIR`: `unlinkat` removes a directory (i.e. `rmdir`).
pub const AT_REMOVEDIR: u32 = 0x200;
/// `AT_EMPTY_PATH`: the path argument is empty and the dirfd itself is the
/// object of the call.
pub const AT_EMPTY_PATH: u32 = 0x1000;
