//! Managed-container process creation and its private launcher protocol.
//!
//! Native runtimes create an exec process inside existing kernel namespaces.
//! gVisor asks the existing Sentry to create a task in its virtual kernel
//! ([`runsc/container`](https://github.com/google/gvisor/tree/master/runsc/container)).
//! Avisor follows that ownership model while retaining host processes: a
//! hidden launcher inherited by a managed sandbox performs the real
//! `fork(2)`, then its child asks the Sentry to install a Gofer-read ELF image
//! through the existing exec trampoline.
//!
//! The private calls in this module are not Linux ABI. They are accepted only
//! from a task marked as internal by the Sentry; ordinary guest tasks receive
//! `ENOSYS`. This keeps the host control descriptor out of guest fd tables and
//! leaves all filesystem access on the Gofer side of the architecture.

use std::io;
use std::os::fd::FromRawFd;
use std::sync::atomic::Ordering;

use avisor_abi::errno;

use crate::child_mem;
use crate::fs::FdTable;
use crate::handlers::Kernel;
use crate::seccomp::Response;
use crate::task::{ControllingTerminal, Task};
use crate::trace;

/// Private x86_64 syscall used to install an externally requested image.
pub const SYS_AVISOR_EXEC: i32 = 0xA715;
/// Largest encoded exec request accepted from the hidden launcher.
pub const MAX_REQUEST: usize = 1024 * 1024;
const SYS_PIDFD_OPEN: libc::c_long = 434;
const SYS_PIDFD_GETFD: libc::c_long = 438;

/// Handle a private managed-launcher syscall.
///
/// The call decodes a launch request from the caller, replaces its inherited
/// process state, and enters the same staged image path as `execve(2)`.
pub async fn dispatch(kernel: &Kernel, task: &Task, number: i32, request: u64, length: u64) -> Response {
    if !task.internal.load(Ordering::Acquire) {
        return Response::ReturnErrno(errno::ENOSYS);
    }
    if number != SYS_AVISOR_EXEC {
        return Response::ReturnErrno(errno::ENOSYS);
    }
    let Ok(length) = usize::try_from(length) else {
        return Response::ReturnErrno(errno::E2BIG);
    };
    if length == 0 || length > MAX_REQUEST {
        return Response::ReturnErrno(errno::E2BIG);
    }
    let bytes = match child_mem::read(task.mem_pid(), request, length as u64) {
        Ok(bytes) => bytes,
        Err(error) => return Response::ReturnErrno(errno_of(&error)),
    };
    let (program, argv, envp, cwd) = match decode_request(&bytes) {
        Ok(request) => request,
        Err(error) => return Response::ReturnErrno(error),
    };
    let mut files = FdTable::new(&[]);
    files.set_cwd(cwd);
    let creds = task.proc_.creds.lock().unwrap().clone();
    let controlling_tty = match duplicate_controlling_tty(task) {
        Ok(terminal) => terminal,
        Err(error) => {
            trace!(
                "managed exec could not retain controlling tty for pid {}: {error}",
                task.real_tgid
            );
            return Response::ReturnErrno(errno_of(&error));
        }
    };
    match crate::exec::stage_external_exec(kernel, task, &program, argv, envp, files, creds).await {
        Ok(()) => {
            *task.proc_.controlling_tty.lock().unwrap() =
                controlling_tty.map(|host_fd| {
                    std::sync::Arc::new(ControllingTerminal {
                        host_fd,
                        foreground_pgid: std::sync::Mutex::new(task.virtual_tgid),
                        session_id: task.virtual_tgid,
                    })
                });
            task.internal.store(false, Ordering::Release);
            Response::ReturnErrno(errno::EINTR)
        }
        Err(error) => Response::ReturnErrno(error),
    }
}

/// Duplicate the managed child's controlling terminal into the Sentry.
///
/// The child has already completed `setsid(2)` and `TIOCSCTTY`, but remains
/// blocked in the private exec syscall. `pidfd_getfd(2)` therefore captures
/// its fd 0 open description without making the detached Sentry join that
/// terminal session. A non-TTY exec records no controlling terminal.
fn duplicate_controlling_tty(
    task: &Task,
) -> io::Result<Option<std::os::fd::OwnedFd>> {
    // SAFETY: pidfd_open targets a live Sentry child and accepts flags zero.
    let pidfd = unsafe { libc::syscall(SYS_PIDFD_OPEN, task.real_tgid, 0) };
    if pidfd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: pidfd is live; fd 0 is stable while the private syscall is
    // blocked, and pidfd_getfd returns a new descriptor owned by the Sentry.
    let terminal = unsafe { libc::syscall(SYS_PIDFD_GETFD, pidfd, libc::STDIN_FILENO, 0) };
    // SAFETY: pidfd_open returned this owned descriptor.
    unsafe { libc::close(pidfd as i32) };
    if terminal < 0 {
        return Err(io::Error::last_os_error());
    }
    let terminal = terminal as i32;
    // SAFETY: isatty only queries the newly duplicated descriptor.
    if unsafe { libc::isatty(terminal) } != 1 {
        // SAFETY: terminal is owned and will not be stored.
        unsafe { libc::close(terminal) };
        return Ok(None);
    }
    // SAFETY: pidfd_getfd returned a new owned descriptor.
    let owned = unsafe { std::os::fd::OwnedFd::from_raw_fd(terminal) };
    Ok(Some(owned))
}

/// Encode one external exec request for [`SYS_AVISOR_EXEC`].
///
/// The private format is a sequence of little-endian length-prefixed UTF-8
/// values: program, argv vector, environment vector, and root-relative cwd.
pub fn encode_request(
    program: &str,
    argv: &[String],
    envp: &[String],
    cwd: &str,
) -> io::Result<Vec<u8>> {
    let mut output = Vec::new();
    put_string(&mut output, program)?;
    put_strings(&mut output, argv)?;
    put_strings(&mut output, envp)?;
    put_string(&mut output, cwd)?;
    if output.len() > MAX_REQUEST {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "managed exec request is too large",
        ));
    }
    Ok(output)
}

fn put_strings(output: &mut Vec<u8>, strings: &[String]) -> io::Result<()> {
    let count = u32::try_from(strings.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too many strings"))?;
    output.extend_from_slice(&count.to_le_bytes());
    for string in strings {
        put_string(output, string)?;
    }
    Ok(())
}

fn put_string(output: &mut Vec<u8>, string: &str) -> io::Result<()> {
    let length = u32::try_from(string.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "string is too large"))?;
    output.extend_from_slice(&length.to_le_bytes());
    output.extend_from_slice(string.as_bytes());
    Ok(())
}

fn decode_request(bytes: &[u8]) -> Result<(String, Vec<String>, Vec<String>, String), i32> {
    let mut decoder = Decoder { bytes, offset: 0 };
    let program = decoder.string()?;
    let argv = decoder.strings()?;
    let envp = decoder.strings()?;
    let cwd = decoder.string()?;
    if decoder.offset != bytes.len() || program.is_empty() || argv.is_empty() {
        return Err(errno::EINVAL);
    }
    Ok((program, argv, envp, cwd))
}

struct Decoder<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl Decoder<'_> {
    fn word(&mut self) -> Result<u32, i32> {
        let end = self.offset.checked_add(4).ok_or(errno::EINVAL)?;
        let word = self.bytes.get(self.offset..end).ok_or(errno::EINVAL)?;
        self.offset = end;
        Ok(u32::from_le_bytes(
            word.try_into().map_err(|_| errno::EINVAL)?,
        ))
    }

    fn string(&mut self) -> Result<String, i32> {
        let length = self.word()? as usize;
        let end = self.offset.checked_add(length).ok_or(errno::EINVAL)?;
        let bytes = self.bytes.get(self.offset..end).ok_or(errno::EINVAL)?;
        self.offset = end;
        String::from_utf8(bytes.to_vec()).map_err(|_| errno::EINVAL)
    }

    fn strings(&mut self) -> Result<Vec<String>, i32> {
        let count = self.word()? as usize;
        if count > 4096 {
            return Err(errno::E2BIG);
        }
        (0..count).map(|_| self.string()).collect()
    }
}

fn errno_of(error: &io::Error) -> i32 {
    error.raw_os_error().unwrap_or(errno::EIO)
}
