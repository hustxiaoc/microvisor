//! In-process `execve`: how a sandboxed program becomes a new program
//! without the host kernel ever exec'ing — Stage 4's centerpiece.
//!
//! ## Why not a real execve?
//!
//! Three blockers, all fundamental to seccomp-notify supervision:
//!
//! 1. **Confinement.** A real `execve` would make the *host* kernel open the
//!    path — the sandbox's virtual `/bin/tr` would resolve against the host
//!    filesystem, escaping the Gofer root.
//! 2. **The filter.** `execve` from a filtered process is trapped; answering
//!    `CONTINUE` execs for real (blocker 1), and any other answer means no
//!    exec happens at all.
//! 3. **Injection.** The supervisor cannot perform syscalls *in* the child;
//!    there is no "set RIP" in the notification response.
//!
//! ## The trampoline
//!
//! The solution is a small piece of *ours* that keeps living in every
//! sandbox task: at spawn, the child installs (pre-filter, via raw
//! `rt_sigaction`) a handler for a **reserved signal** (`SIGUSR2`) pointing
//! at [`exec_trampoline`], a Rust function that lives in the Sentry's own
//! still-mapped text (the loader never unmaps it — see `crate::loader`).
//! Signal handlers survive `fork`/`clone` copies, so every sandbox task
//! carries the trampoline at the same address.
//!
//! On `execve(path, argv, envp)` the Sentry then:
//!
//! 1. Resolves `path` virtually and reads the ELF **through the Gofer**.
//! 2. Plans the layout (pure computation, same `loader::plan` as spawn).
//! 3. Builds the complete initial-stack image — argv/envp/auxv **with every
//!    pointer pre-relocated to base 0** — plus a relocation list, and copies
//!    the ELF segment bytes, all into a fixed `MAP_SHARED` **staging
//!    region** (inherited across fork, so every task sees it).
//! 4. Sends `SIGUSR2` to the exec'ing task and answers the trapped `execve`
//!    with `EINTR`. Probe-verified kernel behavior (see the stage doc): the
//!    pending handled signal runs the trampoline **instead of** the old
//!    program's continuation — with a faithful ucontext.
//! 5. The trampoline re-maps the image (`MAP_FIXED` over the old one),
//!    **re-maps both arenas** (zeroing them — heap secrets must not survive
//!    exec), copies the stack image onto a fresh stack, adds the base to
//!    every relocation slot, and jumps to the entry point with `rsp` at the
//!    image and `rdx = 0`.
//!
//! The trampoline's `mmap`/`mprotect` calls are real syscalls from a
//! filtered task — they trap; the Sentry answers `CONTINUE`. A per-task
//! syscall counter (`Task::trampoline_steps`, exactly `2*n_mappings + 3`) ends
//! "exec-in-flight" mode, after which `mmap` is virtual again.
//!
//! ## Concurrency
//!
//! All sandbox tasks share one staging region, so concurrent execs (or an
//! exec racing a signal delivery) must serialize. A shared atomic gate
//! stays held until the trampoline has finished reading the payload.
//! Unlike [gVisor's loader](https://github.com/google/gvisor/tree/master/pkg/sentry/loader),
//! this trampoline must run inside the application's native address space.
//!
//! Stage 21 note: the gate *word* must stay in the shared region — the
//! release side runs **inside the sandbox child** (the trampoline calls
//! [`release_staging`] after consuming the payload), and a Sentry-local
//! `tokio::sync::Semaphore` could never receive that permit back. What the
//! tokio runtime changes is only where the *waiting* happens: the contended
//! CAS+sleep loop runs on the blocking thread pool (see
//! [`reserve_staging`]), so a busy gate never parks an executor worker.
//!
//! ## Stage 6 file mappings
//!
//! The same reserved signal solves another seccomp-notify limitation:
//! a supervisor cannot inject `mmap(2)` into a stopped child. For a
//! file-backed mapping, the Sentry reads a snapshot through the Gofer,
//! publishes it in staging, and signals the target. The trampoline creates
//! anonymous pages at the arena address, copies the snapshot, applies the
//! requested protection, and patches the interrupted syscall result in its
//! `ucontext`. This mirrors gVisor's Sentry-owned mappings conceptually but
//! deliberately omits a coherent page cache and writable shared mappings.

use std::io;
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};

use avisor_abi::errno;

use crate::child_mem;
use crate::handlers::{Kernel, errno_of};
use crate::loader;
use crate::seccomp::Response;
use crate::shebang::{self, Inspection};
use crate::task::Task;
use crate::trace;

// ---------------------------------------------------------------------------
// The staging region layout
// ---------------------------------------------------------------------------

/// Fixed base of the staging region. Chosen in a low 47-bit hole: above the
/// DYN load base and the arenas (`0x2000_0000_0000`), below the mmap/ASLR
/// ranges (`0x5555…`, `0x7f…`) so `MAP_FIXED_NOREPLACE` collisions are
/// practically impossible — and loud if they ever happen.
pub const STAGING_BASE: u64 = 0x4000_0000_0000;
/// Region size: matches the shared arena so one eager file snapshot can
/// populate any cache extent, including large libraries such as libLLVM.
pub const STAGING_LEN: u64 = 256 * 1024 * 1024;
/// Exec payload data begins after the header and the reserved signal page.
pub const DATA_OFF: u64 = 8192;
/// Signal payload offset, outside the exec header and payload.
pub const SIGNAL_OFF: u64 = 4096;

/// Selects the execve(2) or signal delivery path of the reserved SIGUSR2.
#[derive(Clone, Copy)]
pub(crate) enum StagingKind {
    Exec = 1,
    Signal = 2,
    /// One file-backed `mmap(2)` transaction.
    FileMmap = 3,
    /// One `mprotect(2)` on an existing mapping (Stage 11 shared arena:
    /// the pages are already MAP_SHARED, only the protection changes).
    MprotectOnly = 4,
    /// One fixed `mremap(2)` relocation inside the private mmap arena.
    Mremap = 5,
    /// Populate one pre-mapped shared-arena extent, then apply its requested
    /// protection without replacing the shared physical pages.
    SharedFileMmap = 6,
}

fn staging_owner() -> &'static AtomicI32 {
    // SAFETY: the supervisor maps and initializes this aligned shared word
    // before forking; only atomic operations access it thereafter.
    unsafe { AtomicI32::from_ptr(STAGING_BASE as *mut i32) }
}

fn staging_kind() -> &'static AtomicU64 {
    // SAFETY: the word is aligned and disjoint from the owner and payload.
    unsafe { AtomicU64::from_ptr((STAGING_BASE + 8) as *mut u64) }
}

// Exec payload (u64 words from W_KIND+1..).
const E_ENTRY: usize = 2;
const E_N_MAPPINGS: usize = 3;
const E_MAPPINGS_OFF: usize = 4;
const E_BRK_BASE: usize = 5;
const E_BRK_LEN: usize = 6;
const E_MMAP_BASE: usize = 7;
const E_MMAP_LEN: usize = 8;
const E_STACK_LEN: usize = 9;
const E_BLOB_OFF: usize = 10;
const E_BLOB_LEN: usize = 11;
const E_RSP_OFF: usize = 12;
const E_N_RELOCS: usize = 13;
const E_RELOCS_OFF: usize = 14;
// File-mmap payload. The trampoline maps anonymous pages at M_ADDR, copies
// M_DATA_LEN snapshot bytes from staging, applies M_PROT, then patches the
// interrupted syscall's saved RAX to M_ADDR before returning through
// rt_sigreturn.
const MM_ADDR: usize = 2;
const MM_LEN: usize = 3;
const MM_PROT: usize = 4;
const MM_DATA_OFF: usize = 5;
const MM_DATA_LEN: usize = 6;
// Mremap payload. The trampoline asks the host kernel to move the source VMA
// to the Sentry-selected destination and patches the interrupted result.
const MR_OLD_ADDR: usize = 2;
const MR_OLD_LEN: usize = 3;
const MR_NEW_ADDR: usize = 4;
const MR_NEW_LEN: usize = 5;
// One mapping record = 6 words: map_vaddr, map_len, prot, data_off,
// copy_dst, copy_len. Map ranges are page-aligned (MAP_FIXED demands it);
// the copy may start mid-page at the segment's raw vaddr.
const M_WORDS: usize = 6;

/// Map the shared staging region (called by the supervisor **before** the
/// sandbox fork, so every task inherits it; `MAP_SHARED` so the Sentry's
/// writes are visible in all of them).
///
/// # Safety
/// The address must be free (NOREPLACE makes a collision a loud error, not
/// corruption).
pub unsafe fn map_staging() -> io::Result<()> {
    const MAP_FIXED_NOREPLACE: i32 = 0x100000;
    // SAFETY: fixed-address mapping request; the kernel refuses collisions.
    let p = unsafe {
        libc::mmap(
            STAGING_BASE as *mut libc::c_void,
            STAGING_LEN as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
            -1,
            0,
        )
    };
    if p == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the region is mapped and exclusively ours.
    unsafe {
        (STAGING_BASE as *mut AtomicI32).write(AtomicI32::new(0));
        ((STAGING_BASE + 8) as *mut AtomicU64).write(AtomicU64::new(0));
    }
    Ok(())
}

/// Install the trampoline as the kernel-level `SIGUSR2` handler (called in
/// the child, pre-filter). The handler survives fork/clone copies and our
/// own trampoline-execs (we never unmap the Sentry's text), so every task
/// of the sandbox carries it.
pub fn install_trampoline() -> io::Result<()> {
    /// The kernel x86_64 `struct sigaction` (32 bytes; see abi::signal).
    #[repr(C)]
    struct KernelSigAction {
        handler: u64,
        flags: u64,
        restorer: u64,
        mask: u64,
    }
    const SA_SIGINFO: u64 = 4;
    const SA_RESTORER: u64 = 0x0400_0000;
    const SA_NODEFER: u64 = 0x4000_0000;
    // Cast through the fn-item's pointer type to keep the address-of-code
    // explicit (direct fn-item-as-usize casts are flagged by the compiler).
    let trampoline_addr = exec_trampoline
        as unsafe extern "C" fn(i32, *mut libc::siginfo_t, *mut libc::ucontext_t)
        as usize;
    let restorer_addr = restorer_stub as extern "C" fn() -> ! as usize;
    let act = KernelSigAction {
        handler: trampoline_addr as u64,
        // Exec deliberately jumps out of this handler instead of returning
        // through rt_sigreturn. Without SA_NODEFER the kernel-added SIGUSR2
        // mask would therefore survive forever, preventing later file-mmap
        // transactions after an in-process exec. The staging gate already
        // serializes transactions, so re-entrant delivery is not possible.
        flags: SA_SIGINFO | SA_RESTORER | SA_NODEFER,
        restorer: restorer_addr as u64,
        mask: 0,
    };
    let mut old: KernelSigAction = unsafe { std::mem::zeroed() };
    // SAFETY: act/old are valid 32-byte kernel sigaction structs; SIGUSR2 is
    // 12 on Linux. The raw syscall number avoids libc's larger sigaction.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_rt_sigaction,
            avisor_abi::signal::SIGUSR2,
            &act as *const KernelSigAction,
            &mut old as *mut KernelSigAction,
            8,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The trampoline restorer: `rt_sigreturn` for real (CONTINUE'd by the
/// Sentry), restoring the frame the trampoline constructed. Reached via the
/// `pretcode` field of a delivered signal — never via normal return.
#[unsafe(naked)]
extern "C" fn restorer_stub() -> ! {
    // The handler's ret has popped pretcode. A prologue or libc call would
    // move rsp away from the exact frame location rt_sigreturn(2) expects.
    core::arch::naked_asm!("mov eax, {nr}", "syscall", "ud2", nr = const libc::SYS_rt_sigreturn);
}

/// The trampoline: kernel-level SIGUSR2 handler running *inside* a sandbox
/// task. Dispatches on the staging kind; never returns (exec jumps to the
/// new entry; signal delivery jumps to the program's handler frame).
///
/// # Safety
/// Called by the kernel with a live (sandbox) execution context; reads only
/// the staging region and the arguments; performs no allocation.
unsafe extern "C" fn exec_trampoline(
    _sig: i32,
    info: *mut libc::siginfo_t,
    uctx: *mut libc::ucontext_t,
) {
    let hdr = STAGING_BASE as *const u64;
    // Acquire pairs with publish_staging: the target owns the payload until
    // it has copied every byte it needs.
    match staging_kind().load(Ordering::Acquire) {
        // SAFETY: the published exec payload belongs to this trampoline.
        kind if kind == StagingKind::Exec as u64 => unsafe { trampoline_exec(hdr) },
        // SAFETY: pointers were supplied by the kernel for this signal frame.
        kind if kind == StagingKind::Signal as u64 => unsafe {
            crate::signal::trampoline_deliver(info, uctx)
        },
        // SAFETY: the published mapping payload and ucontext belong to this
        // interrupted mmap syscall.
        kind if kind == StagingKind::FileMmap as u64 => unsafe { trampoline_file_mmap(hdr, uctx) },
        kind if kind == StagingKind::MprotectOnly as u64 => unsafe {
            trampoline_mprotect_only(hdr, uctx)
        },
        kind if kind == StagingKind::Mremap as u64 => unsafe { trampoline_mremap(hdr, uctx) },
        kind if kind == StagingKind::SharedFileMmap as u64 => unsafe {
            trampoline_shared_file_mmap(hdr, uctx)
        },
        _ => {
            // Stale/unknown payload: cannot happen (the Sentry only signals
            // with a fresh payload); die rather than run the wrong program.
            // SAFETY: _exit has no memory effects.
            unsafe { libc::_exit(127) }
        }
    }
}

/// Materialize one Gofer file snapshot in the target task.
///
/// The seccomp user-notification API cannot inject an `mmap(2)` into another
/// process. The reserved signal temporarily enters this trusted trampoline
/// in the child, where a real anonymous `MAP_FIXED` plus `mprotect(2)` can
/// establish the requested mapping. The bytes still came exclusively
/// through the Gofer; the child never receives a host file descriptor.
///
/// # Safety
/// `hdr` and `uctx` are the staging payload and live signal context selected
/// by [`StagingKind::FileMmap`]. All payload bounds were checked before
/// publication.
unsafe fn trampoline_file_mmap(hdr: *const u64, uctx: *mut libc::ucontext_t) {
    // SAFETY: fixed header words were published before the signal.
    let address = unsafe { *hdr.add(MM_ADDR) };
    let length = unsafe { *hdr.add(MM_LEN) } as usize;
    let protection = unsafe { *hdr.add(MM_PROT) } as i32;
    let data_offset = unsafe { *hdr.add(MM_DATA_OFF) };
    let data_length = unsafe { *hdr.add(MM_DATA_LEN) } as usize;

    // Map writable pages first because process_vm_writev cannot populate an
    // execute-only or read-only target. MAP_FIXED is safe here: the Sentry's
    // arena allocator reserved this exact range for the guest mapping.
    let mapped = unsafe {
        libc::mmap(
            address as *mut libc::c_void,
            length,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
            -1,
            0,
        )
    };
    let result = if mapped == libc::MAP_FAILED || mapped != address as *mut libc::c_void {
        -(libc::ENOMEM as i64)
    } else {
        if data_length != 0 {
            // SAFETY: source lies in staging and destination in the fresh RW
            // mapping; the ranges are disjoint.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    (STAGING_BASE + data_offset) as *const u8,
                    address as *mut u8,
                    data_length,
                );
            }
        }
        // SAFETY: exact range just mapped above.
        if unsafe { libc::mprotect(address as *mut libc::c_void, length, protection) } != 0 {
            -(libc::EACCES as i64)
        } else {
            address as i64
        }
    };

    // The original trapped mmap was answered EINTR to enter this handler.
    // Replace that saved result with the mapping address (or a kernel-style
    // negative errno), then return through rt_sigreturn to the instruction
    // after the original syscall.
    // SAFETY: REG_RAX is an in-bounds x86_64 general-register index.
    unsafe {
        (*uctx).uc_mcontext.gregs[libc::REG_RAX as usize] = result;
    }
    release_staging();
}

/// The exec half of the trampoline: map the staged image in place, zero the
/// arenas, build the stack, jump. Every mmap/mprotect here traps and is
/// CONTINUE'd by the Sentry (counted by `Task::trampoline_steps`).
unsafe fn trampoline_exec(hdr: *const u64) -> ! {
    // SAFETY: all reads are from the staging header the Sentry just wrote.
    let (n_mappings, mappings_off) = unsafe { (*hdr.add(E_N_MAPPINGS), *hdr.add(E_MAPPINGS_OFF)) };
    for i in 0..n_mappings as usize {
        // SAFETY: mapping records are 6 words each at mappings_off.
        let m = unsafe { hdr.add((mappings_off / 8) as usize + i * M_WORDS) };
        let vaddr = unsafe { *m };
        let len = unsafe { *m.add(1) } as usize;
        let prot = unsafe { *m.add(2) } as i32;
        let data_off = unsafe { *m.add(3) };
        let copy_dst = unsafe { *m.add(4) };
        let copy_len = unsafe { *m.add(5) } as usize;
        // Map RW first, copy, then apply the segment's real permissions —
        // the loader's own recipe (see loader::load).
        // SAFETY: MAP_FIXED over the (old-image) range; the kernel replaces
        // it. The trampoline's own code lives in the Sentry's mappings, far
        // from the image span.
        let mapped = unsafe {
            libc::mmap(
                vaddr as *mut libc::c_void,
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
                -1,
                0,
            )
        };
        if mapped == libc::MAP_FAILED || mapped != vaddr as *mut libc::c_void {
            // An exec the trampoline cannot map is unrecoverable; die rather
            // than run a corrupted image (the Sentry reports the exit).
            // SAFETY: _exit has no memory effects.
            unsafe { libc::_exit(126) };
        }
        if data_off != 0 && copy_len > 0 {
            // SAFETY: src is the staged segment bytes (copy_len of them);
            // dst is copy_dst inside the freshly mapped, still-writable
            // range (the map covers [vaddr, vaddr+len) ⊇ the copy).
            unsafe {
                std::ptr::copy_nonoverlapping(
                    (STAGING_BASE + data_off) as *const u8,
                    copy_dst as *mut u8,
                    copy_len,
                );
            }
        }
        // Always called (even for RW segments) so the Sentry's syscall count
        // stays exact.
        // SAFETY: the range is mapped (checked above).
        unsafe { libc::mprotect(vaddr as *mut libc::c_void, len, prot) };
    }

    // Re-map the arenas: fresh zero pages — the new program must not see the
    // old program's heap. Fixed addresses from the plan.
    // SAFETY: same fixed-address replacement argument as above; the staging
    // region and the Sentry's own mappings do not overlap the arenas.
    let (brk_base, brk_len) = unsafe { (*hdr.add(E_BRK_BASE), *hdr.add(E_BRK_LEN)) };
    unsafe {
        libc::mmap(
            brk_base as *mut libc::c_void,
            brk_len as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
            -1,
            0,
        );
    }
    let (mmap_base, mmap_len) = unsafe { (*hdr.add(E_MMAP_BASE), *hdr.add(E_MMAP_LEN)) };
    unsafe {
        libc::mmap(
            mmap_base as *mut libc::c_void,
            mmap_len as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED | libc::MAP_NORESERVE,
            -1,
            0,
        );
    }

    // Fresh stack; copy the staged image; rebase every pointer slot.
    // SAFETY: plain anonymous mapping; the returned address is the base.
    let stack_len = unsafe { *hdr.add(E_STACK_LEN) } as usize;
    let stack = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            stack_len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    let blob_off = unsafe { *hdr.add(E_BLOB_OFF) };
    let blob_len = unsafe { *hdr.add(E_BLOB_LEN) } as usize;
    let rsp_off = unsafe { *hdr.add(E_RSP_OFF) };
    let base = ((stack as u64) + stack_len as u64 - blob_len as u64) & !0xF;
    // SAFETY: base..base+blob_len is inside the fresh stack; the source is
    // the staged blob.
    unsafe {
        std::ptr::copy_nonoverlapping(
            (STAGING_BASE + blob_off) as *const u8,
            base as *mut u8,
            blob_len,
        );
    }
    let n_relocs = unsafe { *hdr.add(E_N_RELOCS) } as usize;
    let relocs_off = unsafe { *hdr.add(E_RELOCS_OFF) } as usize;
    for i in 0..n_relocs {
        // SAFETY: reloc entries are u64 offsets within the blob.
        let r = unsafe { *hdr.add(relocs_off / 8 + i) } as usize;
        // SAFETY: r + 8 <= blob_len (the Sentry emitted them); base+r is the
        // pointer slot to rebase from the planned base 0 to `base`.
        unsafe {
            let slot = (base + r as u64) as *mut u64;
            *slot += base;
        }
    }
    let rsp = base + rsp_off;
    let entry = unsafe { *hdr.add(E_ENTRY) };
    release_staging();

    // Jump. Process-entry contract: rsp at argc, rdx = 0 (no atexit hook).
    // Explicit registers (see trampoline_deliver for why in(reg) + sequential
    // movs is unsafe).
    // SAFETY: rsp points at the synthesized initial stack (16-byte aligned by
    // construction); entry is the image's entry point; the filter is still
    // installed so every subsequent syscall stays supervised.
    unsafe {
        std::arch::asm!(
            "mov rsp, r10",
            "xor edx, edx",
            "jmp rax",
            in("r10") rsp,
            in("rax") entry,
            options(noreturn)
        );
    }
}

// ---------------------------------------------------------------------------
// The execve syscall
// ---------------------------------------------------------------------------

/// `execve(path, argv, envp)` — `man 2 execve`, virtualized per the module
/// docs. On success the answer is `EINTR` and the trampoline does the rest;
/// on failure the answer is the real errno and the old program continues.
pub async fn sys_execve(k: &Kernel, t: &Task, path: u64, argv_ptr: u64, envp_ptr: u64) -> Response {
    match exec_staged(k, t, path, argv_ptr, envp_ptr).await {
        Ok(()) => Response::ReturnErrno(errno::EINTR),
        Err(err) => Response::ReturnErrno(err),
    }
}

/// Prepare the image, then reserve and publish its staging payload.
async fn exec_staged(
    k: &Kernel,
    t: &Task,
    path: u64,
    argv_ptr: u64,
    envp_ptr: u64,
) -> Result<(), i32> {
    let resolved = k
        .resolve_path_pub(t, avisor_abi::AT_FDCWD as u64, path)
        .await?;
    let argv = read_strvec(t, argv_ptr)
        .inspect_err(|err| trace!("execve({resolved}): argv errno {err}"))?;
    let envp = read_strvec(t, envp_ptr)
        .inspect_err(|err| trace!("execve({resolved}): envp errno {err}"))?;
    stage_image(k, t, &resolved, argv, envp, None).await
}

/// Stage a fresh image for a process created by the managed-container
/// launcher.
///
/// Unlike [`sys_execve`], this replaces the fork snapshot with explicitly
/// supplied stdio/cwd and credentials before publishing the image. The ELF
/// and interpreter still come exclusively through the existing Gofer.
pub async fn stage_external_exec(
    kernel: &Kernel,
    task: &Task,
    program: &str,
    argv: Vec<String>,
    envp: Vec<String>,
    files: crate::fs::FdTable,
    creds: crate::task::Creds,
) -> Result<(), i32> {
    let resolved = crate::fs::normalize(program);
    stage_image(kernel, task, &resolved, argv, envp, Some((files, creds))).await
}

/// Read, plan, and publish one executable image.
///
/// `fresh_process` is present only for managed external exec. Ordinary
/// `execve(2)` preserves the existing process's fd table and credentials.
async fn stage_image(
    k: &Kernel,
    t: &Task,
    resolved: &str,
    mut argv: Vec<String>,
    envp: Vec<String>,
    fresh_process: Option<(crate::fs::FdTable, crate::task::Creds)>,
) -> Result<(), i32> {
    // 1. Resolve a bounded `#!` chain through the Gofer. An iterative loop
    // avoids recursive async futures while preserving Linux's argv ordering
    // for nested interpreter scripts.
    let original_path = resolved;
    let interpreter_cwd = fresh_process
        .as_ref()
        .map(|(files, _)| files.cwd().to_string())
        .unwrap_or_else(|| t.proc_.files.lock().unwrap().cwd().to_string());
    let mut executable_path = resolved.to_string();
    let mut argument_path = guest_absolute(resolved);
    let mut script_redirects = 0usize;
    let file_bytes = loop {
        let bytes = read_via_gofer(k, &executable_path).await.map_err(|error| {
            trace!("execve({original_path}): Gofer read of {executable_path} failed: {error}");
            errno_of(&error)
        })?;
        match shebang::inspect(&bytes)? {
            Inspection::Elf => break bytes,
            Inspection::Script(directive) => {
                if script_redirects == shebang::MAX_SCRIPT_RECURSION {
                    trace!("execve({original_path}): shebang recursion limit exceeded");
                    return Err(errno::ELOOP);
                }
                argv = shebang::rewrite_argv(&argument_path, argv, &directive);
                executable_path = interpreter_lookup_path(&directive.interpreter, &interpreter_cwd);
                // Linux preserves the interpreter spelling from the
                // directive in argv[0], including a relative path. If that
                // interpreter is another script, it becomes the script-path
                // entry inserted by the next rewrite.
                argument_path = directive.interpreter.clone();
                script_redirects += 1;
            }
        }
    };
    // 2. Parse and plan.
    let image = match avisor_abi::elf::parse(&file_bytes) {
        Ok(i) => i,
        Err(e) => {
            trace!("execve({original_path}): ELF parse failed: {e}");
            return Err(errno::ENOEXEC);
        }
    };
    let mut plan = match loader::plan(&image) {
        Ok(p) => p,
        Err(e) => {
            trace!("execve({original_path}): plan failed: {e}");
            return Err(errno::ENOEXEC);
        }
    };
    if let Some(interpreter_path) = plan.interpreter_path.clone() {
        let interpreter_resolved = crate::fs::normalize(&interpreter_path);
        let interpreter_bytes = read_via_gofer(k, &interpreter_resolved).await.map_err(|error| {
            trace!("execve({original_path}): ELF interpreter {interpreter_path} read failed: {error}");
            errno_of(&error)
        })?;
        let interpreter = avisor_abi::elf::parse(&interpreter_bytes).map_err(|error| {
            trace!("execve({original_path}): ELF interpreter parse failed: {error}");
            errno::ENOEXEC
        })?;
        loader::attach_interpreter(&mut plan, &interpreter).map_err(|error| {
            trace!("execve({original_path}): ELF interpreter plan failed: {error}");
            errno::ENOEXEC
        })?;
    }
    // 3. Stack image (pointers planned at base 0).
    let image2 = match loader::build_stack_image(&plan, &argv, &envp) {
        Ok(i) => i,
        Err(e) => {
            trace!("execve: stack image failed: {e}");
            return Err(errno::E2BIG);
        }
    };
    // 4. Write the staging region: header, mapping table, segment data,
    //    stack blob, relocation table. Capacity check first.
    let n_mappings = plan.segments.len();
    let mappings_bytes = (n_mappings * M_WORDS * 8) as u64;
    let relocs_bytes = (image2.relocs.len() * 8) as u64;
    let data_off = DATA_OFF;
    let seg_data_off = data_off + mappings_bytes;
    let seg_bytes: u64 = plan
        .segments
        .iter()
        .map(|segment| avisor_abi::page_ceil(segment.data.len() as u64))
        .sum();
    let blob_off = seg_data_off + seg_bytes;
    // Every table in the staging region is u64-word addressed; the blob's
    // byte length is arbitrary, so the relocation table starts at the next
    // 8-byte boundary (a misaligned u64 read here panics in debug builds —
    // caught by the panic-in-the-trampoline heisenbug).
    let align8 = |v: u64| (v + 7) & !7;
    let relocs_off = align8(blob_off + image2.blob.len() as u64);
    let end = relocs_off + relocs_bytes;
    if end > STAGING_LEN {
        trace!("execve({original_path}): image too large for the staging region");
        return Err(errno::E2BIG);
    }
    reserve_staging(t.real_tgid).await;

    // SAFETY: the staging region is mapped read/write for STAGING_LEN; all
    // offsets were bounds-checked above.
    unsafe {
        let hdr = STAGING_BASE as *mut u64;
        hdr.add(E_ENTRY).write(plan.entry);
        hdr.add(E_N_MAPPINGS).write(n_mappings as u64);
        hdr.add(E_MAPPINGS_OFF).write(data_off);
        hdr.add(E_BRK_BASE).write(plan.brk.arena().start);
        hdr.add(E_BRK_LEN).write(plan.brk.arena().len);
        hdr.add(E_MMAP_BASE).write(plan.mmap_arena.start);
        hdr.add(E_MMAP_LEN).write(plan.mmap_arena.len);
        hdr.add(E_STACK_LEN).write(loader::STACK_LEN);
        hdr.add(E_BLOB_OFF).write(blob_off);
        hdr.add(E_BLOB_LEN).write(image2.blob.len() as u64);
        hdr.add(E_RSP_OFF).write(image2.rsp_off);
        hdr.add(E_N_RELOCS).write(image2.relocs.len() as u64);
        hdr.add(E_RELOCS_OFF).write(relocs_off);

        let mut cursor = seg_data_off;
        for (i, seg) in plan.segments.iter().enumerate() {
            // MAP_FIXED requires page-aligned ranges (loader::load maps
            // page_floor(vaddr)..page_ceil(vaddr+memsz)); the copy itself
            // lands at the segment's raw, possibly unaligned vaddr.
            let map_start = avisor_abi::page_floor(seg.vaddr);
            let map_end = avisor_abi::page_ceil(seg.vaddr + seg.memsz);
            let m = STAGING_BASE as *mut u64;
            let idx = (data_off / 8) as usize + i * M_WORDS;
            m.add(idx).write(map_start);
            m.add(idx + 1).write(map_end - map_start);
            m.add(idx + 2).write(seg.prot as u32 as u64);
            m.add(idx + 3)
                .write(if seg.data.is_empty() { 0 } else { cursor });
            m.add(idx + 4).write(seg.vaddr);
            m.add(idx + 5).write(seg.data.len() as u64);
            if !seg.data.is_empty() {
                std::ptr::copy_nonoverlapping(
                    seg.data.as_ptr(),
                    (STAGING_BASE + cursor) as *mut u8,
                    seg.data.len(),
                );
                cursor += avisor_abi::page_ceil(seg.data.len() as u64);
            }
        }
        std::ptr::copy_nonoverlapping(
            image2.blob.as_ptr(),
            (STAGING_BASE + blob_off) as *mut u8,
            image2.blob.len(),
        );
        for (i, r) in image2.relocs.iter().enumerate() {
            ((STAGING_BASE + relocs_off) as *mut u64).add(i).write(*r);
        }
    }

    // 5. Sentry-side state for the post-exec process (the old program is
    //    blocked and can never observe these).
    {
        if let Some((files, creds)) = fresh_process {
            *t.proc_.files.lock().unwrap() = files;
            *t.proc_.creds.lock().unwrap() = creds;
        }
        // Drop close-on-exec fds.
        let mut files = t.proc_.files.lock().unwrap();
        for fd in files.cloexec_fds() {
            let slot = files.remove_slot(fd).expect("cloexec fd present");
            crate::pollables::close_slot_side_effects(k, slot);
            files.remove_from_epoll_sets(fd);
        }
        // Reset the memory model (fresh arenas from the plan).
        *t.proc_.mem.lock().unwrap() = crate::mem::AddressSpace::from_plan(&plan);
        // Reset caught signal dispositions; keep the mask; drop pending.
        let mut signals = t.proc_.signals.lock().unwrap();
        for action in signals.actions.iter_mut() {
            if action.handler > avisor_abi::signal::SIG_IGN {
                *action = Default::default();
            }
        }
        signals.pending = 0;
        signals.pending_thread.clear();
        signals.pending_timer_info.clear();
        // POSIX timers are deleted by a successful execve(2); interval
        // timers intentionally survive and therefore remain untouched.
        signals.posix_timers.clear();
        signals.next_posix_timer_id = 0;
        // Exec de-threads the process: only the surviving thread's mask
        // remains meaningful (Linux keeps that thread's mask across exec).
        signals.masks.retain(|tid, _| *tid == t.real_tid);
        drop(signals);
        // Linux exposes the final executable interpreter through /proc, while
        // argv still contains each script path inserted by binfmt_script.
        *t.proc_.exe.lock().unwrap() = executable_path.clone();
        *t.proc_.argv.lock().unwrap() = argv.clone();
        // `PR_SET_KEEPCAPS` is always cleared by a successful execve(2),
        // independently of whether the new image changes credentials.
        t.keepcaps.store(false, Ordering::Relaxed);
    }

    // 6. The trampoline performs exactly 2*n_mappings mapping syscalls plus
    //    brk mmap, arena mmap, stack mmap.
    let steps = (n_mappings * 2 + 3) as i64;
    t.trampoline_steps.store(steps, Ordering::Release);

    // 7. Signal + answer EINTR: the trampoline runs on the return path.
    publish_staging(StagingKind::Exec);
    // SAFETY: send the reserved signal to the exact tracked sandbox thread.
    if unsafe {
        libc::syscall(
            libc::SYS_tgkill,
            t.real_tgid,
            t.real_tid,
            avisor_abi::signal::SIGUSR2,
        )
    } != 0
    {
        let error = errno_of(&io::Error::last_os_error());
        t.trampoline_steps.store(0, Ordering::Release);
        release_staging();
        return Err(error);
    }
    trace!(
        "execve({original_path}) staged as {executable_path}: {n_mappings} mappings, {} blob bytes",
        image2.blob.len()
    );
    Ok(())
}

/// Read a whole file through the Gofer (positioned reads in 1 MiB chunks).
async fn read_via_gofer(k: &Kernel, resolved: &str) -> io::Result<Vec<u8>> {
    // The ELF file is parsed in Sentry memory and only its PT_LOAD contents
    // are copied into staging. Limiting the input to half the staging size
    // incorrectly rejected large but valid executables such as Node.js whose
    // complete file is about 117 MiB while its loadable segments still fit
    // in the 128 MiB transaction. The precise staged-size check in
    // `stage_image` remains authoritative and returns E2BIG when the selected
    // segments, stack image, and relocation table do not fit.
    k.gofer
        .lock()
        .await
        .read_whole_file(resolved, STAGING_LEN)
        .await
}

/// Convert a root-relative Gofer key back to the absolute path Linux exposes
/// in the argv entries inserted by `binfmt_script`.
fn guest_absolute(path: &str) -> String {
    format!("/{}", crate::fs::normalize(path))
}

/// Resolve a shebang interpreter for Gofer lookup.
///
/// Unlike a script path already resolved by `execve(2)`, Linux permits the
/// interpreter token itself to be relative and resolves it from the calling
/// process's current working directory.
fn interpreter_lookup_path(interpreter: &str, cwd: &str) -> String {
    if interpreter.starts_with('/') {
        crate::fs::normalize(interpreter)
    } else {
        crate::fs::normalize(&format!("{cwd}/{interpreter}"))
    }
}

/// Read a NULL-terminated `char **`-style argv/envp vector from the child.
fn read_strvec(t: &Task, ptr: u64) -> Result<Vec<String>, i32> {
    let mut out = Vec::new();
    let mut addr = ptr;
    for _ in 0..1024 {
        let word = child_mem::read(t.mem_pid(), addr, 8).map_err(|e| errno_of(&e))?;
        let p = u64::from_le_bytes(word[0..8].try_into().unwrap());
        if p == 0 {
            return Ok(out);
        }
        let s = child_mem::read_cstr(t.mem_pid(), p, 128 * 1024).map_err(|e| errno_of(&e))?;
        out.push(s);
        addr += 8;
    }
    Err(errno::E2BIG)
}

/// Reserve the staging mapping for one execve(2) or signal transaction.
/// The caller must publish a payload or release the gate on failure.
///
/// The mutual-exclusion primitive is the `staging_owner` word in the shared
/// staging region, **not** a Sentry-local `tokio::sync::Semaphore`: the
/// release side runs inside the sandbox child (the trampoline calls
/// [`release_staging`] once it has consumed the payload), and a child can
/// zero a shared word but could never return a semaphore permit to the
/// parent's runtime — a semaphore-based gate deadlocks on the first
/// child-side release. What Stage 21 changes is where the contended wait
/// runs: the 1 ms CAS+sleep loop is offloaded to the blocking thread pool
/// so a busy gate never parks a tokio executor worker. The owner-pid
/// bookkeeping (and its reaping via [`reap_staging`]) is unchanged.
pub(crate) async fn reserve_staging(tgid: i32) {
    let acquired = tokio::task::spawn_blocking(move || {
        while staging_owner()
            .compare_exchange(0, tgid, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    })
    .await;
    if let Err(error) = acquired {
        // The blocking pool only fails to run the closure if the runtime is
        // going away; the gate word is unaffected either way, so proceed —
        // the worst case is the same unbounded wait the pre-tokio spin had.
        trace!("staging gate wait task failed: {error}");
    }
    staging_kind().store(0, Ordering::Relaxed);
}

/// Publish a complete payload before sending the reserved signal to its owner.
pub(crate) fn publish_staging(kind: StagingKind) {
    staging_kind().store(kind as u64, Ordering::Release);
}

/// Publish one materialized mapping and enter the trusted child trampoline.
///
/// The caller has already reserved `address..address+length` in the arena
/// and read `data` through the Gofer. The original `mmap(2)` notification is
/// answered with `EINTR`; signal delivery replaces that saved result with
/// the mapping address before returning to user space.
pub(crate) async fn stage_file_mmap(
    task: &Task,
    address: u64,
    length: u64,
    protection: u32,
    data: &[u8],
) -> Response {
    if data.len() as u64 > length || DATA_OFF + data.len() as u64 > STAGING_LEN {
        return Response::ReturnErrno(errno::ENOMEM);
    }
    reserve_staging(task.real_tgid).await;
    // SAFETY: staging is writable for STAGING_LEN and the payload bounds
    // were checked above.
    unsafe {
        let header = STAGING_BASE as *mut u64;
        header.add(MM_ADDR).write(address);
        header.add(MM_LEN).write(length);
        header.add(MM_PROT).write(u64::from(protection));
        header.add(MM_DATA_OFF).write(DATA_OFF);
        header.add(MM_DATA_LEN).write(data.len() as u64);
        std::ptr::copy_nonoverlapping(
            data.as_ptr(),
            (STAGING_BASE + DATA_OFF) as *mut u8,
            data.len(),
        );
    }
    // The trampoline performs one mmap and one mprotect. Both must execute
    // in the child rather than being virtualized by the syscall dispatcher.
    task.trampoline_steps.store(2, Ordering::Release);
    publish_staging(StagingKind::FileMmap);
    // SAFETY: send the reserved signal to this exact sandbox thread.
    if unsafe {
        libc::syscall(
            libc::SYS_tgkill,
            task.real_tgid,
            task.real_tid,
            avisor_abi::signal::SIGUSR2,
        )
    } != 0
    {
        task.trampoline_steps.store(0, Ordering::Release);
        release_staging();
        return Response::ReturnErrno(errno_of(&io::Error::last_os_error()));
    }
    trace!(
        "file mmap staged: address={address:#x}, length={length:#x}, bytes={}",
        data.len()
    );
    Response::ReturnErrno(errno::EINTR)
}

/// The mprotect-only trampoline (Stage 11): the shared arena's pages are
/// already mapped MAP_SHARED at spawn, so establishing a mapping's
/// protection needs no mmap — just one mprotect in the calling process
/// (per-process VMA split; other processes keep their own protections).
///
/// # Safety
/// `hdr` and `uctx` are the staging payload and live signal context selected
/// by [`StagingKind::MprotectOnly`].
unsafe fn trampoline_mprotect_only(hdr: *const u64, uctx: *mut libc::ucontext_t) {
    // SAFETY: fixed header words were published before the signal.
    let address = unsafe { *hdr.add(MM_ADDR) };
    let length = unsafe { *hdr.add(MM_LEN) } as usize;
    let protection = unsafe { *hdr.add(MM_PROT) } as i32;
    // SAFETY: the range is inside the pre-mapped shared arena.
    let result = if unsafe { libc::mprotect(address as *mut libc::c_void, length, protection) } != 0
    {
        -(libc::EACCES as i64)
    } else {
        address as i64
    };
    // SAFETY: REG_RAX is an in-bounds x86_64 general-register index.
    unsafe {
        (*uctx).uc_mcontext.gregs[libc::REG_RAX as usize] = result;
    }
    release_staging();
}

/// Populate one shared-arena file extent from Gofer-sourced staging bytes.
///
/// A released extent can retain `PROT_READ` in this process even after the
/// global allocator reuses it. `process_vm_writev(2)` respects that VMA
/// protection, so the Sentry cannot reliably copy directly into the target.
/// The trusted target-side trampoline temporarily makes the already-shared
/// pages writable, copies the snapshot, and restores the guest's requested
/// protection. It never maps a host file or replaces the shared VMA.
///
/// # Safety
/// `hdr` and `uctx` belong to a published
/// [`StagingKind::SharedFileMmap`] transaction. The Sentry validated that
/// the destination is a reserved shared-arena extent and that the source
/// bytes fit inside both the staging region and destination.
unsafe fn trampoline_shared_file_mmap(hdr: *const u64, uctx: *mut libc::ucontext_t) {
    // SAFETY: fixed header words were published before the signal.
    let address = unsafe { *hdr.add(MM_ADDR) };
    let length = unsafe { *hdr.add(MM_LEN) } as usize;
    let protection = unsafe { *hdr.add(MM_PROT) } as i32;
    let data_offset = unsafe { *hdr.add(MM_DATA_OFF) };
    let data_length = unsafe { *hdr.add(MM_DATA_LEN) } as usize;

    // SAFETY: the range is an existing shared-arena VMA reserved exclusively
    // for this cache entry. Changing protection does not replace its shared
    // physical pages.
    let writable = unsafe {
        libc::mprotect(
            address as *mut libc::c_void,
            length,
            libc::PROT_READ | libc::PROT_WRITE,
        )
    };
    let result = if writable != 0 {
        -(libc::EACCES as i64)
    } else {
        if data_length != 0 {
            // SAFETY: source lies in staging and destination in the writable
            // reserved shared extent; the checked ranges are disjoint.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    (STAGING_BASE + data_offset) as *const u8,
                    address as *mut u8,
                    data_length,
                );
            }
        }
        // SAFETY: exact shared extent made writable above.
        if unsafe { libc::mprotect(address as *mut libc::c_void, length, protection) } != 0 {
            -(libc::EACCES as i64)
        } else {
            address as i64
        }
    };
    // SAFETY: REG_RAX is an in-bounds x86_64 general-register index.
    unsafe {
        (*uctx).uc_mcontext.gregs[libc::REG_RAX as usize] = result;
    }
    release_staging();
}

/// Grow or relocate one private arena mapping in the target address space.
///
/// For in-place growth, the Sentry reserves the adjacent virtual range and
/// this trampoline first turns the loader's pre-mapped reservation into a
/// real VMA hole. For relocation, the Sentry chooses a nonoverlapping
/// destination. The target thread executes the real kernel operation so VMA
/// protections and resident pages remain kernel-managed.
///
/// # Safety
/// `hdr` and `uctx` are the staging payload and live signal context selected
/// by [`StagingKind::Mremap`]. Both ranges were validated against the private
/// arena before publication, and the destination was reserved exclusively.
unsafe fn trampoline_mremap(hdr: *const u64, uctx: *mut libc::ucontext_t) {
    // SAFETY: fixed header words were published before the signal.
    let old_address = unsafe { *hdr.add(MR_OLD_ADDR) };
    let old_length = unsafe { *hdr.add(MR_OLD_LEN) } as usize;
    let new_address = unsafe { *hdr.add(MR_NEW_ADDR) };
    let new_length = unsafe { *hdr.add(MR_NEW_LEN) } as usize;
    let in_place = old_address == new_address;
    let tail_result = if in_place {
        // The private arena was pre-mapped at process creation. Linux can
        // extend a VMA only into an actual hole, so remove precisely the
        // allocator-reserved tail before invoking mremap.
        let tail_address = old_address + old_length as u64;
        let tail_length = new_length - old_length;
        // SAFETY: the tail is page-aligned, lies inside the private arena,
        // and was reserved exclusively by the Sentry before publication.
        unsafe { libc::munmap(tail_address as *mut libc::c_void, tail_length) }
    } else {
        0
    };
    // SAFETY: the source is a live private-arena mapping. The in-place tail
    // is now a hole; the relocation destination is a nonoverlapping range
    // reserved by the Sentry allocator.
    let moved = unsafe {
        if in_place {
            libc::mremap(
                old_address as *mut libc::c_void,
                old_length,
                new_length,
                libc::MREMAP_MAYMOVE,
            )
        } else {
            libc::mremap(
                old_address as *mut libc::c_void,
                old_length,
                new_length,
                libc::MREMAP_MAYMOVE | libc::MREMAP_FIXED,
                new_address as *mut libc::c_void,
            )
        }
    };
    let result = if tail_result != 0 || moved == libc::MAP_FAILED {
        -i64::from(
            io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::ENOMEM),
        )
    } else {
        moved as i64
    };
    // SAFETY: REG_RAX is an in-bounds x86_64 general-register index.
    unsafe {
        (*uctx).uc_mcontext.gregs[libc::REG_RAX as usize] = result;
    }
    release_staging();
}

/// Stage one mprotect-only transaction (Stage 11 shared arena): the pages
/// already exist MAP_SHARED; the child just applies the protection. The
/// original trapped syscall is answered EINTR; the trampoline replaces the
/// saved result with the address (or a negative errno).
pub(crate) async fn stage_mprotect(
    task: &Task,
    address: u64,
    length: u64,
    protection: u32,
) -> Response {
    reserve_staging(task.real_tgid).await;
    // SAFETY: staging is writable for STAGING_LEN.
    unsafe {
        let header = STAGING_BASE as *mut u64;
        header.add(MM_ADDR).write(address);
        header.add(MM_LEN).write(length);
        header.add(MM_PROT).write(u64::from(protection));
    }
    // The trampoline performs one mprotect, which must execute in the child.
    task.trampoline_steps.store(1, Ordering::Release);
    publish_staging(StagingKind::MprotectOnly);
    // SAFETY: send the reserved signal to this exact sandbox thread.
    if unsafe {
        libc::syscall(
            libc::SYS_tgkill,
            task.real_tgid,
            task.real_tid,
            avisor_abi::signal::SIGUSR2,
        )
    } != 0
    {
        task.trampoline_steps.store(0, Ordering::Release);
        release_staging();
        return Response::ReturnErrno(errno_of(&io::Error::last_os_error()));
    }
    Response::ReturnErrno(errno::EINTR)
}

/// Stage one shared-arena file copy and protection transaction.
///
/// `data` must have been read through the Gofer. The target task temporarily
/// makes the existing shared VMA writable, copies these bytes, and restores
/// `protection`; the interrupted `mmap(2)` receives `address` on success.
pub(crate) async fn stage_shared_file_mmap(
    task: &Task,
    address: u64,
    length: u64,
    protection: u32,
    data: &[u8],
) -> Response {
    if data.len() as u64 > length || DATA_OFF + data.len() as u64 > STAGING_LEN {
        return Response::ReturnErrno(errno::ENOMEM);
    }
    reserve_staging(task.real_tgid).await;
    // SAFETY: staging is writable for STAGING_LEN and the payload bounds
    // were checked above.
    unsafe {
        let header = STAGING_BASE as *mut u64;
        header.add(MM_ADDR).write(address);
        header.add(MM_LEN).write(length);
        header.add(MM_PROT).write(u64::from(protection));
        header.add(MM_DATA_OFF).write(DATA_OFF);
        header.add(MM_DATA_LEN).write(data.len() as u64);
        std::ptr::copy_nonoverlapping(
            data.as_ptr(),
            (STAGING_BASE + DATA_OFF) as *mut u8,
            data.len(),
        );
    }
    // The trampoline performs two mprotect calls around the copy.
    task.trampoline_steps.store(2, Ordering::Release);
    publish_staging(StagingKind::SharedFileMmap);
    // SAFETY: send the reserved signal to this exact sandbox thread.
    if unsafe {
        libc::syscall(
            libc::SYS_tgkill,
            task.real_tgid,
            task.real_tid,
            avisor_abi::signal::SIGUSR2,
        )
    } != 0
    {
        task.trampoline_steps.store(0, Ordering::Release);
        release_staging();
        return Response::ReturnErrno(errno_of(&io::Error::last_os_error()));
    }
    Response::ReturnErrno(errno::EINTR)
}

/// Stage one private-arena `mremap(2)` growth or relocation.
///
/// The interrupted guest syscall is answered with `EINTR`; the trusted
/// child-side trampoline performs the real operation and replaces saved
/// `RAX` with the resulting address or negative host errno. Equal old/new
/// addresses request in-place growth and consume a preliminary `munmap(2)`
/// trampoline syscall for the arena tail.
pub(crate) async fn stage_mremap(
    task: &Task,
    old_address: u64,
    old_length: u64,
    new_address: u64,
    new_length: u64,
) -> Response {
    reserve_staging(task.real_tgid).await;
    // SAFETY: staging is writable for STAGING_LEN and these fixed words are
    // disjoint from the owner/kind atomics.
    unsafe {
        let header = STAGING_BASE as *mut u64;
        header.add(MR_OLD_ADDR).write(old_address);
        header.add(MR_OLD_LEN).write(old_length);
        header.add(MR_NEW_ADDR).write(new_address);
        header.add(MR_NEW_LEN).write(new_length);
    }
    task.trampoline_steps.store(
        if old_address == new_address { 2 } else { 1 },
        Ordering::Release,
    );
    publish_staging(StagingKind::Mremap);
    // SAFETY: send the reserved signal to this exact sandbox thread.
    if unsafe {
        libc::syscall(
            libc::SYS_tgkill,
            task.real_tgid,
            task.real_tid,
            avisor_abi::signal::SIGUSR2,
        )
    } != 0
    {
        task.trampoline_steps.store(0, Ordering::Release);
        release_staging();
        return Response::ReturnErrno(errno_of(&io::Error::last_os_error()));
    }
    trace!(
        "mremap staged: old={old_address:#x}/{old_length:#x}, \
         new={new_address:#x}/{new_length:#x}"
    );
    Response::ReturnErrno(errno::EINTR)
}

/// Release the gate after the trampoline's final read or a failed send.
///
/// Deliberately synchronous and async-agnostic: it runs inside the sandbox
/// child (the trampoline, where no runtime exists) and on dispatch error
/// paths alike — it touches only the shared gate words.
pub(crate) fn release_staging() {
    staging_kind().store(0, Ordering::Relaxed);
    staging_owner().store(0, Ordering::Release);
}

/// Reclaim a staging reservation abandoned by a reaped process.
///
/// Runs on the supervisor's main reaper thread, so it must stay synchronous:
/// clearing the shared owner word is enough to free the next acquirer.
pub(crate) fn reap_staging(tgid: i32) {
    let _ = staging_owner().compare_exchange(tgid, 0, Ordering::Release, Ordering::Relaxed);
}
