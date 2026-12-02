//! Minimal ELF64 parser for static and dynamically linked x86_64 executables.
//!
//! An ELF file is a header (`Elf64_Ehdr`) followed by a program-header table
//! (`Elf64_Phdr[]`); each `PT_LOAD` entry describes one span of the file that
//! must appear at a given virtual address in memory (`p_offset`/`p_filesz` on
//! disk → `p_vaddr`/`p_memsz` in memory, with the `p_memsz - p_filesz` tail
//! zero-filled — that tail is the `.bss`). `man 5 elf` has the full format;
//! gVisor's loader (in `pkg/sentry/loader/`) handles many more cases
//! (`PT_TLS`, `PT_GNU_RELRO`, architecture-specific properties, ...).
//! Microvisor Stage 6 additionally reads `PT_INTERP`, while leaving the
//! interpreter itself responsible for TLS and dynamic relocations.
//!
//! Parsing is pure safe code over a byte slice so it is trivially testable;
//! mapping the segments into a process is the sentry loader's job.

use crate::{PROT_EXEC, PROT_READ, PROT_WRITE};

/// `e_ident[0..4]`: the magic bytes `\x7fELF`.
const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
/// `e_ident[EI_CLASS]`: 64-bit objects.
const ELFCLASS64: u8 = 2;
/// `e_ident[EI_DATA]`: little-endian.
const ELFDATA2LSB: u8 = 1;
/// `e_machine`: x86-64 (`EM_X86_64`).
const EM_X86_64: u16 = 62;

/// `e_type`: a fixed-address executable.
pub const ET_EXEC: u16 = 2;
/// `e_type`: a position-independent executable (needs a load base chosen by us).
pub const ET_DYN: u16 = 3;

/// `p_type`: a loadable segment — the only type Stage 1 acts on.
pub const PT_LOAD: u32 = 1;
/// `p_type`: path of the ELF interpreter, normally `ld-linux-x86-64.so.2`.
pub const PT_INTERP: u32 = 3;

/// `p_flags` bits (note: these are the *ELF* values, not `PROT_*`).
pub const PF_X: u32 = 0x1;
pub const PF_W: u32 = 0x2;
pub const PF_R: u32 = 0x4;

/// One parsed `Elf64_Phdr`, host-endian.
#[derive(Debug, Clone, Copy)]
pub struct ProgramHeader {
    /// Segment type (`PT_*`).
    pub p_type: u32,
    /// Segment permissions (`PF_*` bitmask).
    pub p_flags: u32,
    /// Offset of the segment's bytes in the file.
    pub p_offset: u64,
    /// Virtual address the segment must be loaded at (ET_EXEC) or relative
    /// to the load base (ET_DYN).
    pub p_vaddr: u64,
    /// Bytes present in the file.
    pub p_filesz: u64,
    /// Bytes occupied in memory (`p_memsz >= p_filesz`; the tail is .bss).
    pub p_memsz: u64,
}

/// A parsed ELF image: everything the loader needs, borrowed from the
/// original file bytes.
#[derive(Debug)]
pub struct ElfImage<'a> {
    /// The whole file, kept so segments can be copied out of it.
    pub bytes: &'a [u8],
    /// `e_type`: `ET_EXEC` or `ET_DYN`.
    pub elf_type: u16,
    /// `e_entry`: virtual entry point (`_start`).
    pub entry: u64,
    /// `e_phoff`: file offset of the program-header table (needed to
    /// synthesize `AT_PHDR`).
    pub phoff: u64,
    /// The program-header table, parsed.
    pub phdrs: Vec<ProgramHeader>,
}

/// Errors from [`parse`]. Deliberately coarse: a sandbox loader rejects or
/// accepts, it does not negotiate.
#[derive(Debug, PartialEq, Eq)]
pub enum ElfError {
    /// Too small to contain an ELF header.
    TooSmall,
    /// Bad magic / class / endianness / machine.
    NotX86_64Elf,
    /// Unsupported `e_type` (only ET_EXEC and ET_DYN are loadable).
    UnsupportedType(u16),
    /// A program header points outside the file.
    PhdrOutOfBounds,
    /// `PT_INTERP` is not a non-empty NUL-terminated UTF-8 path.
    InvalidInterpreter,
}

impl core::fmt::Display for ElfError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooSmall => write!(f, "file too small for an ELF header"),
            Self::NotX86_64Elf => write!(f, "not a 64-bit little-endian x86_64 ELF"),
            Self::UnsupportedType(t) => write!(f, "unsupported ELF type {t} (need ET_EXEC or ET_DYN)"),
            Self::PhdrOutOfBounds => write!(f, "program header extends past end of file"),
            Self::InvalidInterpreter => write!(f, "PT_INTERP is not a valid NUL-terminated UTF-8 path"),
        }
    }
}

impl ElfImage<'_> {
    /// Return the `PT_INTERP` path requested by a dynamically linked image.
    ///
    /// The path is an absolute guest path interpreted relative to the
    /// sandbox root. Static executables return `Ok(None)`.
    ///
    /// # Errors
    /// Returns [`ElfError::InvalidInterpreter`] for an empty, unterminated,
    /// or non-UTF-8 interpreter field, matching Linux's `ENOEXEC` rejection
    /// of malformed executable metadata (`man 2 execve`).
    pub fn interpreter(&self) -> Result<Option<&str>, ElfError> {
        let Some(header) = self.phdrs.iter().find(|header| header.p_type == PT_INTERP) else {
            return Ok(None);
        };
        let start = header.p_offset as usize;
        let end = start + header.p_filesz as usize;
        let field = &self.bytes[start..end];
        let Some(path) = field.strip_suffix(&[0]) else {
            return Err(ElfError::InvalidInterpreter);
        };
        if path.is_empty() || path.contains(&0) {
            return Err(ElfError::InvalidInterpreter);
        }
        std::str::from_utf8(path)
            .map(Some)
            .map_err(|_| ElfError::InvalidInterpreter)
    }
}

impl std::error::Error for ElfError {}

/// Read a little-endian u16/u32/u64 at `off`. Callers bounds-check first.
fn u16_at(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn u64_at(b: &[u8], off: usize) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(w)
}

/// Parse `bytes` as an x86_64 ELF executable image.
///
/// # Errors
/// Returns [`ElfError`] if the file is not a well-formed x86_64 ET_EXEC/ET_DYN.
pub fn parse(bytes: &[u8]) -> Result<ElfImage<'_>, ElfError> {
    // Elf64_Ehdr is 64 bytes; e_ident is the first 16.
    if bytes.len() < 64 {
        return Err(ElfError::TooSmall);
    }
    if bytes[0..4] != ELF_MAGIC || bytes[4] != ELFCLASS64 || bytes[5] != ELFDATA2LSB {
        return Err(ElfError::NotX86_64Elf);
    }
    if u16_at(bytes, 18) != EM_X86_64 {
        // e_machine at offset 18.
        return Err(ElfError::NotX86_64Elf);
    }

    let elf_type = u16_at(bytes, 16);
    if elf_type != ET_EXEC && elf_type != ET_DYN {
        return Err(ElfError::UnsupportedType(elf_type));
    }

    let entry = u64_at(bytes, 24);
    let phoff = u64_at(bytes, 32);
    let phentsize = u16_at(bytes, 54) as usize;
    let phnum = u16_at(bytes, 56) as usize;

    // Each Elf64_Phdr is 56 bytes; the header records the stride so future
    // format revisions fail here instead of being misparsed.
    if phentsize != 56 {
        return Err(ElfError::NotX86_64Elf);
    }
    let table_end = phoff as usize + phnum * phentsize;
    if table_end > bytes.len() {
        return Err(ElfError::PhdrOutOfBounds);
    }

    let mut phdrs = Vec::with_capacity(phnum);
    for i in 0..phnum {
        let off = phoff as usize + i * phentsize;
        let ph = ProgramHeader {
            p_type: u32_at(bytes, off),
            p_flags: u32_at(bytes, off + 4),
            p_offset: u64_at(bytes, off + 8),
            p_vaddr: u64_at(bytes, off + 16),
            // p_paddr (off + 24) is unused on Linux; skipped.
            p_filesz: u64_at(bytes, off + 32),
            p_memsz: u64_at(bytes, off + 40),
            // p_align (off + 48) is informational for us: we always map
            // page-aligned spans, which satisfies any power-of-two alignment.
        };
        if ph.p_offset.checked_add(ph.p_filesz).ok_or(ElfError::PhdrOutOfBounds)? > bytes.len() as u64 {
            return Err(ElfError::PhdrOutOfBounds);
        }
        phdrs.push(ph);
    }

    Ok(ElfImage {
        bytes,
        elf_type,
        entry,
        phoff,
        phdrs,
    })
}

/// Translate ELF `PF_*` segment permissions to `PROT_*` mmap permissions.
/// The bit values differ (ELF: X=1,W=2,R=4; mmap: R=1,W=2,X=4), so this is a
/// real mapping, not a cast.
pub fn pf_to_prot(pf: u32) -> u32 {
    let mut prot = 0;
    if pf & PF_R != 0 {
        prot |= PROT_READ;
    }
    if pf & PF_W != 0 {
        prot |= PROT_WRITE;
    }
    if pf & PF_X != 0 {
        prot |= PROT_EXEC;
    }
    prot
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal in-memory ELF: header + one PT_LOAD.
    fn tiny_elf() -> Vec<u8> {
        let mut b = vec![0u8; 64 + 56 + 16];
        b[0..4].copy_from_slice(&ELF_MAGIC);
        b[4] = ELFCLASS64;
        b[5] = ELFDATA2LSB;
        b[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        b[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        b[24..32].copy_from_slice(&0x400000u64.to_le_bytes()); // entry
        b[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        b[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
        b[56..58].copy_from_slice(&1u16.to_le_bytes()); // phnum
        // One PT_LOAD covering the 16 payload bytes at file offset 120.
        let p = 64;
        b[p..p + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        b[p + 4..p + 8].copy_from_slice(&PF_R.to_le_bytes());
        b[p + 8..p + 16].copy_from_slice(&120u64.to_le_bytes()); // offset
        b[p + 16..p + 24].copy_from_slice(&0x400000u64.to_le_bytes()); // vaddr
        b[p + 32..p + 40].copy_from_slice(&16u64.to_le_bytes()); // filesz
        b[p + 40..p + 48].copy_from_slice(&32u64.to_le_bytes()); // memsz
        b
    }

    #[test]
    fn parses_minimal_image() {
        let b = tiny_elf();
        let img = parse(&b).expect("parse");
        assert_eq!(img.elf_type, ET_EXEC);
        assert_eq!(img.entry, 0x400000);
        assert_eq!(img.phdrs.len(), 1);
        assert_eq!(img.phdrs[0].p_memsz, 32);
    }

    #[test]
    fn rejects_garbage() {
        assert_eq!(parse(&[0u8; 8]).unwrap_err(), ElfError::TooSmall);
        let mut b = tiny_elf();
        b[0] = 0;
        assert_eq!(parse(&b).unwrap_err(), ElfError::NotX86_64Elf);
    }

    #[test]
    fn reads_interpreter_path() {
        let mut bytes = tiny_elf();
        let path = b"/lib64/ld-linux-x86-64.so.2\0";
        let interpreter_offset = bytes.len();
        bytes.extend_from_slice(path);
        bytes[56..58].copy_from_slice(&2u16.to_le_bytes());
        bytes.splice(120..120, std::iter::repeat_n(0, 56));

        let header = 64 + 56;
        bytes[header..header + 4].copy_from_slice(&PT_INTERP.to_le_bytes());
        bytes[header + 8..header + 16]
            .copy_from_slice(&(interpreter_offset as u64 + 56).to_le_bytes());
        bytes[header + 32..header + 40].copy_from_slice(&(path.len() as u64).to_le_bytes());
        bytes[header + 40..header + 48].copy_from_slice(&(path.len() as u64).to_le_bytes());

        let image = parse(&bytes).expect("parse dynamic metadata");
        assert_eq!(
            image.interpreter().expect("valid PT_INTERP"),
            Some("/lib64/ld-linux-x86-64.so.2")
        );
    }

    #[test]
    fn prot_mapping() {
        assert_eq!(pf_to_prot(PF_R | PF_X), PROT_READ | PROT_EXEC);
        assert_eq!(pf_to_prot(PF_R | PF_W), PROT_READ | PROT_WRITE);
        assert_eq!(pf_to_prot(0), 0);
    }
}
