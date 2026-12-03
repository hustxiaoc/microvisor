//! Reading and writing the sandboxed child's memory from the supervisor.
//!
//! Syscall arguments arrive as raw addresses in the *child's* address space;
//! to service `write(fd, buf, len)` the supervisor must first copy `buf` out
//! of the child. We use `process_vm_readv(2)`/`process_vm_writev(2)`: the
//! ptrace-family syscalls designed exactly for this, requiring no stop/resume
//! of the target (the child is already blocked inside its trapped syscall).
//!
//! Permission: a parent may always process_vm_* its own child under the
//! default Yama scope (`kernel.yama.ptrace_scope = 1`). This is the same
//! mechanism gVisor's ptrace platform uses to access the application.
//!
//! # TOCTOU honesty
//!
//! Between our read of a child buffer and our use of it, the child could
//! (in a multi-threaded future) modify it. Stage 1 runs single-threaded
//! sandbox programs and the child is blocked during servicing, so the race
//! is theoretical today; Stage 4 (threads) must revisit this, as gVisor does
//! with its `HostMemory` copying rules.

use std::io;

/// Copy `len` bytes from `remote_addr` in process `pid` into a fresh Vec.
///
/// # Errors
/// `EFAULT` if any part of the remote range is unmapped (the kernel reports
/// a short read, which we convert).
pub fn read(pid: libc::pid_t, remote_addr: u64, len: u64) -> io::Result<Vec<u8>> {
    // Cap single transfers: a hostile len must not make the supervisor
    // allocate unbounded memory. 16 MiB dwarfs any Stage 1 write.
    const MAX: u64 = 16 * 1024 * 1024;
    if len > MAX {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    let mut buf = vec![0u8; len as usize];
    let n = read_into(pid, remote_addr, &mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

/// Copy into a caller-provided buffer; returns bytes actually copied.
pub fn read_into(pid: libc::pid_t, remote_addr: u64, buf: &mut [u8]) -> io::Result<usize> {
    let local = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let remote = libc::iovec {
        iov_base: remote_addr as usize as *mut libc::c_void,
        iov_len: buf.len(),
    };
    // SAFETY: both iovecs describe valid buffers of the stated lengths; the
    // kernel copies remote→local and touches nothing else.
    let n = unsafe { libc::process_vm_readv(pid, &local, 1, &remote, 1, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if (n as usize) < buf.len() {
        // Short read == part of the remote range is unmapped.
        return Err(io::Error::from_raw_os_error(libc::EFAULT));
    }
    Ok(n as usize)
}

/// Write `data` to `remote_addr` in process `pid`.
///
/// # Errors
/// `EFAULT` on unmapped remote ranges (short write).
pub fn write(pid: libc::pid_t, remote_addr: u64, data: &[u8]) -> io::Result<()> {
    let n = write_partial(pid, remote_addr, data)?;
    if n < data.len() {
        return Err(io::Error::from_raw_os_error(libc::EFAULT));
    }
    Ok(())
}

/// Write as much of `data` as the mapped remote range accepts.
///
/// The returned byte count may be shorter than `data.len()`. This exposes
/// `process_vm_writev(2)`'s partial-copy result for vectored syscalls, where
/// Linux reports progress completed before a later iovec fault.
pub fn write_partial(pid: libc::pid_t, remote_addr: u64, data: &[u8]) -> io::Result<usize> {
    let local = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    let remote = libc::iovec {
        iov_base: remote_addr as usize as *mut libc::c_void,
        iov_len: data.len(),
    };
    // SAFETY: mirror of read_into; kernel copies local→remote.
    let n = unsafe { libc::process_vm_writev(pid, &local, 1, &remote, 1, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(n as usize)
}

/// Read a NUL-terminated C string from the child, up to `max` bytes.
/// Used by path-taking syscalls (Stage 2); provided now for completeness.
pub fn read_cstr(pid: libc::pid_t, remote_addr: u64, max: usize) -> io::Result<String> {
    let mut out = Vec::new();
    // Read in chunks until the NUL or the cap; simple and sufficient.
    let mut addr = remote_addr;
    while out.len() < max {
        let chunk = read(pid, addr, 64)?;
        if let Some(pos) = chunk.iter().position(|&b| b == 0) {
            out.extend_from_slice(&chunk[..pos]);
            break;
        }
        out.extend_from_slice(&chunk);
        addr += chunk.len() as u64;
    }
    String::from_utf8(out).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
}
