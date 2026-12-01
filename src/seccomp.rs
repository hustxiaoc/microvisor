//! Seccomp primitives: classic-BPF filter construction and the
//! `SECCOMP_RET_USER_NOTIF` notification channel.
//!
//! This module plays the role that gVisor's *platform* layer plays in the
//! real Sentry ([`pkg/sentry/platform`](https://github.com/google/gvisor/tree/master/pkg/sentry/platform)):
//! it is the mechanism that moves a syscall out of the sandboxed process and
//! into our supervisor. gVisor implements that role with ptrace, KVM, or its
//! systrap stubs; Microvisor deliberately diverges and uses the kernel's
//! user-notification API (`seccomp(2)` + `SECCOMP_RET_USER_NOTIF`, available
//! since kernel 5.0), because it is unprivileged, avoids a per-syscall
//! context switch into a tracer, and handles multi-threaded sandboxes
//! naturally. The trade-offs are discussed in `docs/LEARNING_PLAN.md`.
//!
//! Layout of this module:
//! 1. Kernel ABI constants, transcribed from `linux/seccomp.h`,
//!    `linux/bpf_common.h` and `linux/audit.h`. We define them by hand rather
//!    than importing every one from `libc` — these numbers *are* the kernel
//!    ABI, and transcribing them is part of the Stage 0 exercise.
//! 2. A classic-BPF program builder producing the filter we install.
//! 3. Safe wrappers around the notification ioctls (`RECV` / `SEND` /
//!    `ID_VALID`) and the `seccomp()` installation call itself.

use std::io;
use std::mem::size_of;
use std::os::unix::io::RawFd;

// ---------------------------------------------------------------------------
// 1. Kernel ABI constants
// ---------------------------------------------------------------------------

/// `seccomp(2)` operation: install a classic-BPF filter program.
/// (`linux/seccomp.h`: `#define SECCOMP_SET_MODE_FILTER 1`)
const SECCOMP_SET_MODE_FILTER: i32 = 1;

/// Filter-installation flag: instead of silently enforcing the filter, create
/// a "notification listener" fd and return it from `seccomp()`. Syscalls the
/// filter answers with `SECCOMP_RET_USER_NOTIF` are then delivered to whoever
/// holds that fd.
/// (`linux/seccomp.h`: `#define SECCOMP_FILTER_FLAG_NEW_LISTENER (1UL << 3)`)
const SECCOMP_FILTER_FLAG_NEW_LISTENER: i32 = 1 << 3;

/// seccomp return value: terminate the whole process. We use it as the
/// fail-closed default when the BPF program sees a non-x86_64 frame, because
/// syscall numbers are architecture-specific and a filter written for one ABI
/// is meaningless (and dangerous) for another.
/// (`linux/seccomp.h`: `#define SECCOMP_RET_KILL_PROCESS 0x80000000U`)
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;

/// seccomp return value: do NOT run the syscall; queue a notification to the
/// listener fd and block the caller until the supervisor answers.
/// (`linux/seccomp.h`: `#define SECCOMP_RET_USER_NOTIF 0x7fc00000U`)
const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;

/// seccomp return value: run the syscall normally.
/// (`linux/seccomp.h`: `#define SECCOMP_RET_ALLOW 0x7fff0000U`)
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

/// `audit.h` architecture tag for little-endian 64-bit x86:
/// `EM_X86_64 (62) | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`.
/// The filter must check `seccomp_data.arch` because syscall numbers are
/// architecture-specific: nr 39 is `getpid` on x86_64 but `mkdir` on i386.
/// (`linux/audit.h`: `#define AUDIT_ARCH_X86_64 (EM_X86_64|__AUDIT_ARCH_64BIT|__AUDIT_ARCH_LE)`)
const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;

/// Offsets into `struct seccomp_data`, which the BPF program reads as its
/// "packet". Layout (`linux/seccomp.h`):
/// `int nr; __u32 arch; __u64 instruction_pointer; __u64 args[6];`
const SECCOMP_DATA_NR_OFFSET: u32 = 0;
const SECCOMP_DATA_ARCH_OFFSET: u32 = 4;

// Classic-BPF instruction class/op constants (`linux/bpf_common.h`). A BPF
// instruction is `code: u16, jt: u8, jf: u8, k: u32`; these are the `code`
// bits we need: load a 32-bit word at an absolute offset, compare-and-jump,
// and return.
const BPF_LD: u16 = 0x00; // load into the accumulator A
const BPF_W: u16 = 0x00; // word (32-bit) width
const BPF_ABS: u16 = 0x20; // absolute offset addressing
const BPF_JMP: u16 = 0x05; // jump instruction class
const BPF_JEQ: u16 = 0x10; // "jump if A == k" comparison
const BPF_K: u16 = 0x00; // constant operand
const BPF_RET: u16 = 0x06; // return instruction class

/// Build one classic-BPF statement (`BPF_STMT(code, k)`): no jump offsets.
const fn bpf_stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter { code, jt: 0, jf: 0, k }
}

/// Build one classic-BPF conditional jump (`BPF_JUMP(code, k, jt, jf)`):
/// if `A <op> k` jump forward `jt` instructions, else jump forward `jf`.
const fn bpf_jump(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

// ---------------------------------------------------------------------------
// 2. The filter program
// ---------------------------------------------------------------------------

/// Build the classic-BPF program for a filter that traps `trapped` (a list of
/// x86_64 syscall numbers) and allows everything else.
///
/// The generated program, in pseudocode:
///
/// ```text
///   if seccomp_data.arch != AUDIT_ARCH_X86_64: return KILL_PROCESS
///   if seccomp_data.nr in trapped:             return USER_NOTIF
///   otherwise:                                 return ALLOW
/// ```
///
/// Known Stage 0 gap, deliberate: the x32 ABI shares the x86_64 kernel but
/// sets bit 30 (`__X32_SYSCALL_BIT`) in the syscall number, so x32 syscalls
/// compare unequal to our trapped numbers and fall through to ALLOW. A real
/// sandbox must mask that bit (gVisor's filters do); we note it here and
/// revisit it in Stage 1 when the filter grows up.
fn build_filter_program(trapped: &[i32]) -> Vec<libc::sock_filter> {
    // BPF jump offsets are a single byte, so a filter can never express more
    // than ~250 trapped syscalls this way; Stage 0 uses exactly one. Assert
    // rather than silently wrap.
    debug_assert!(trapped.len() <= 200, "too many trapped syscalls for one BPF jump table");

    let mut prog = Vec::with_capacity(trapped.len() + 6);

    // -- Step 1: architecture check (fail closed on mismatch). --------------
    // A = seccomp_data.arch
    prog.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, SECCOMP_DATA_ARCH_OFFSET));
    // if A == AUDIT_ARCH_X86_64 skip the kill (jt=1), else fall into it (jf=0)
    prog.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0));
    prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));

    // -- Step 2: compare the syscall number against each trapped nr. --------
    // A = seccomp_data.nr
    prog.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, SECCOMP_DATA_NR_OFFSET));
    for (i, nr) in trapped.iter().enumerate() {
        // Jump distance from the instruction *after* this one to the
        // USER_NOTIF return at the end of the program. Matching syscalls
        // jump there; non-matching ones fall through to the next comparison.
        let jt = (trapped.len() - i) as u8;
        prog.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, *nr as u32, jt, 0));
    }

    // -- Step 3: default allow; trapped syscalls become notifications. ------
    prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF));
    prog
}

/// Owned file descriptor for the notification listener that
/// `seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, ...)`
/// returns.
///
/// The fd is the supervisor's handle to every trapped syscall of every
/// process that inherited the filter. When the last copy is closed, pending
/// notifications fail with `-ENOSYS` — which is also why the sandboxed child
/// must close its inherited copy: a sandboxee holding this fd could read and
/// answer its *own* notifications, defeating supervision entirely.
pub struct NotifyFd(RawFd);

impl NotifyFd {
    /// Borrow the raw fd, e.g. for `poll(2)`.
    pub fn raw(&self) -> RawFd {
        self.0
    }
}

impl Drop for NotifyFd {
    fn drop(&mut self) {
        // SAFETY: we own this fd (created by seccomp(2), never duplicated),
        // so closing it exactly once here is correct.
        unsafe {
            let _ = libc::close(self.0);
        }
    }
}

/// Install a `USER_NOTIF` filter on the *calling* process that traps the
/// given x86_64 syscall numbers, and return the notification listener fd.
///
/// The filter is inherited by all future children across `fork(2)` and
/// preserved across `execve(2)` — that is what lets a parent install the
/// filter once and then spawn an arbitrary supervised child.
///
/// # Errors
/// Returns the OS error if `prctl` or `seccomp` fails. The most likely cause
/// on an old or restricted kernel is `EINVAL`/`EPERM` for `NEW_LISTENER`.
pub fn install_user_notif_filter(trapped: &[i32]) -> io::Result<NotifyFd> {
    // `no_new_privs` is mandatory: without CAP_SYS_ADMIN the kernel only lets
    // a process install seccomp filters after it has promised (via this
    // flag) that execve can never grant it new privileges (setuid binaries).
    // Children inherit the flag together with the filter.
    // SAFETY: prctl with these arguments touches no userspace memory.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let mut prog = build_filter_program(trapped);
    let fprog = libc::sock_fprog {
        // BPF programs are limited to BPF_MAXINSNS (4096) instructions, far
        // above anything we build, so this truncation is theoretical.
        len: prog.len() as u16,
        filter: prog.as_mut_ptr(),
    };

    // SAFETY: the kernel copies `fprog` and the program it points to during
    // the call; `prog` (heap) and `fprog` (stack) both outlive the call, and
    // no userspace memory is retained by the kernel afterwards.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::c_long::from(SECCOMP_SET_MODE_FILTER),
            libc::c_long::from(SECCOMP_FILTER_FLAG_NEW_LISTENER),
            &fprog as *const libc::sock_fprog,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(NotifyFd(fd as RawFd))
}

// ---------------------------------------------------------------------------
// 3. The notification channel
// ---------------------------------------------------------------------------

/// Mirror of `struct seccomp_data` (`linux/seccomp.h`): the trapped syscall's
/// number, calling architecture, instruction pointer, and raw arguments.
#[repr(C)]
#[derive(Default, Clone, Copy, Debug)]
pub struct SeccompData {
    /// Syscall number (x86_64 numbering, guarded by the arch check).
    pub nr: i32,
    /// `AUDIT_ARCH_*` tag of the caller.
    pub arch: u32,
    /// Address of the instruction after the `syscall` instruction.
    pub instruction_pointer: u64,
    /// The six syscall arguments as raw 64-bit words, in ABI order.
    pub args: [u64; 6],
}

/// Mirror of `struct seccomp_notif` (`linux/seccomp.h`): the kernel-to-
/// supervisor message delivered by `SECCOMP_IOCTL_NOTIF_RECV`. Exactly 80
/// bytes on x86_64; the ioctl request number encodes that size, so a layout
/// mistake here fails loudly at runtime rather than corrupting memory.
#[repr(C)]
#[derive(Default)]
struct SeccompNotif {
    id: u64,
    pid: u32,
    flags: u32,
    data: SeccompData,
}

/// Mirror of `struct seccomp_notif_resp` (`linux/seccomp.h`): the supervisor-
/// to-kernel reply sent with `SECCOMP_IOCTL_NOTIF_SEND`. 24 bytes on x86_64.
///
/// Semantics of the fields (`man 2 seccomp`, `seccomp_unotify(2)`):
/// - `error` != 0: the syscall fails with this value (must be a *negative*
///   errno); `val` is ignored.
/// - `error` == 0, `flags` == 0: the syscall is skipped and returns `val`.
/// - `flags` has `SECCOMP_USER_NOTIF_FLAG_CONTINUE`: the syscall executes
///   for real; `val`/`error` are ignored.
#[repr(C)]
#[derive(Default)]
struct SeccompNotifResp {
    id: u64,
    val: i64,
    error: i32,
    flags: u32,
}

// --- ioctl request numbers -------------------------------------------------
//
// `_IOWR(type, nr, size)` encodes direction, a magic byte, a sequence number
// and the struct size into one u32 (`asm-generic/ioctl.h`). We compute the
// numbers from `size_of::<T>()` so that a wrong struct layout changes the
// request number and fails instead of silently misbehaving. (This encoding
// is the generic one, correct for x86_64.)
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

/// `_IOC(dir, type, nr, size)` from `asm-generic/ioctl.h`.
const fn ioc(dir: u32, ty: u32, nr: u32, size: u32) -> u32 {
    (dir << 30) | (size << 16) | (ty << 8) | nr
}

/// `SECCOMP_IOC_MAGIC` from `linux/seccomp.h`: the ASCII character '!'.
const SECCOMP_IOC_MAGIC: u32 = b'!' as u32;

/// `_IOWR(SECCOMP_IOC_MAGIC, 0, struct seccomp_notif)` — dequeue the next
/// pending notification (blocks while none is pending).
const SECCOMP_IOCTL_NOTIF_RECV: u32 =
    ioc(IOC_READ | IOC_WRITE, SECCOMP_IOC_MAGIC, 0, size_of::<SeccompNotif>() as u32);

/// `_IOWR(SECCOMP_IOC_MAGIC, 1, struct seccomp_notif_resp)` — answer a
/// previously received notification.
const SECCOMP_IOCTL_NOTIF_SEND: u32 =
    ioc(IOC_READ | IOC_WRITE, SECCOMP_IOC_MAGIC, 1, size_of::<SeccompNotifResp>() as u32);

/// `_IOW(SECCOMP_IOC_MAGIC, 2, __u64)` — check that a notification id still
/// refers to a live, still-blocked task.
const SECCOMP_IOCTL_NOTIF_ID_VALID: u32 =
    ioc(IOC_WRITE, SECCOMP_IOC_MAGIC, 2, size_of::<u64>() as u32);

/// A decoded `seccomp_notif`: one trapped syscall, ready to be answered.
#[repr(C)]
#[derive(Default, Clone, Copy, Debug)]
pub struct Notification {
    /// Unique id of this notification; required to send the response and to
    /// check the trapped task's liveness via `ID_VALID`.
    pub id: u64,
    /// PID (in our pid namespace) of the task that made the syscall.
    pub pid: u32,
    /// Syscall number and raw arguments.
    pub data: SeccompData,
}

/// Dequeue the next trapped syscall from the listener fd. Blocks until one
/// is available; retries transparently on `EINTR` (e.g. a caught signal).
pub fn recv_notification(fd: RawFd) -> io::Result<Notification> {
    let mut notif = SeccompNotif::default();
    loop {
        // SAFETY: `notif` is a valid, writable, correctly sized repr(C)
        // buffer that the kernel fills in; `fd` is a live notify fd owned by
        // the caller. No memory is retained by the kernel after the call.
        let ret = unsafe { libc::ioctl(fd, SECCOMP_IOCTL_NOTIF_RECV as _, &mut notif) };
        if ret == 0 {
            break;
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
    Ok(Notification {
        id: notif.id,
        pid: notif.pid,
        data: notif.data,
    })
}

/// How the supervisor wants a trapped syscall to conclude.
///
/// (The kernel also offers `SECCOMP_USER_NOTIF_FLAG_CONTINUE` — "execute the
/// syscall for real", kernel >= 5.9 — which we will add when a stage needs
/// it; Stage 0 always injects a value or an errno.)
pub enum Response {
    /// Skip the syscall and inject `value` as its return value. This is the
    /// whole point of the exercise: the supervisor, not the kernel, decides
    /// what the sandboxed program sees.
    ReturnValue(i64),
    /// Skip the syscall and fail it with the given errno (passed positive,
    /// e.g. `libc::ENOSYS`; negated for the wire format here).
    ReturnErrno(i32),
}

/// Answer a previously received notification.
///
/// # Errors
/// `ENOENT` means the trapped task died (or was answered) between `RECV` and
/// `SEND`; callers usually want to treat that as "nothing left to answer"
/// rather than a fatal error.
pub fn respond(fd: RawFd, id: u64, response: Response) -> io::Result<()> {
    let mut resp = SeccompNotifResp {
        id,
        ..Default::default()
    };
    match response {
        Response::ReturnValue(value) => {
            resp.val = value;
            resp.error = 0;
            resp.flags = 0;
        }
        Response::ReturnErrno(errno) => {
            debug_assert!(errno > 0, "errno is passed positive; negation happens here");
            resp.error = -errno;
            resp.val = 0;
            resp.flags = 0;
        }
    }
    // SAFETY: `resp` is a valid, correctly sized repr(C) buffer; the kernel
    // reads it during the call and retains nothing afterwards.
    let ret = unsafe { libc::ioctl(fd, SECCOMP_IOCTL_NOTIF_SEND as _, &mut resp) };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Check that a notification id still refers to a live, blocked task.
///
/// This narrows — but cannot close — the race between `RECV` and `SEND`: the
/// task can still die right after the check, in which case `SEND` fails with
/// `ENOENT` and the caller handles that too.
pub fn notification_id_valid(fd: RawFd, id: u64) -> bool {
    let mut id = id;
    // SAFETY: `id` is a valid, writable u64; the kernel only reads it.
    // Returns 0 while the notification is outstanding, -1/ENOENT once the
    // trapped task has completed or been killed.
    unsafe { libc::ioctl(fd, SECCOMP_IOCTL_NOTIF_ID_VALID as _, &mut id) == 0 }
}
