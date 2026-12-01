//! errno values (`asm-generic/errno-base.h`, `asm-generic/errno.h`).
//!
//! We return these from syscall handlers as *positive* numbers; the
//! supervisor negates them onto the wire, because the kernel's convention is
//! that a syscall "returns" `-errno` in `rax`.

pub const EPERM: i32 = 1;
pub const ENOENT: i32 = 2;
pub const EBADF: i32 = 9;
pub const ENOMEM: i32 = 12;
pub const EFAULT: i32 = 14;
pub const ENOTDIR: i32 = 20;
pub const EISDIR: i32 = 21;
pub const EINVAL: i32 = 22;
pub const ESPIPE: i32 = 29;
pub const ENOSYS: i32 = 38;
pub const ENODEV: i32 = 19;
