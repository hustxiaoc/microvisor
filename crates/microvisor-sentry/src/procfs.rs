//! Synthetic `/proc` and `/sys` — Stage 4's pseudo-filesystem stubs.
//!
//! Real programs read a handful of `/proc` files to understand themselves:
//! `ps`, `top`, language runtimes, and shells all poke at `/proc/self/*`.
//! gVisor generates these from its kernel model
//! ([`pkg/sentry/fsimpl/procfs`](https://github.com/google/gvisor/tree/master/pkg/sentry/fsimpl/procfs));
//! Microvisor synthesizes a static-but-plausible subset at **open time**
//! from the requesting task's state, served as an in-Sentry `MemFile` fd
//! (regular-file semantics: read/lseek/fstat, always poll-ready).
//!
//! Supported today (extended on demand — the trace-driven rule from
//! `AGENTS.md` applies): `/proc/self/{status,stat,cmdline,exe}`, the same
//! for `/proc/<pid>/` of the calling sandbox process, plus `/proc/{cpuinfo,meminfo,
//! mounts}` and a few `/sys/kernel/*` identity strings.
//!
//! Documented divergence: content is generated at open and never refreshed
//! (a long-held fd sees a snapshot — fine for the one-shot readers that
//! dominate in practice).

use std::sync::{Arc, Mutex};

use microvisor_abi::errno;

use crate::child_mem;
use crate::fs::{FdEntry, MemFileState};
use crate::handlers::{errno_of, Kernel};
use crate::seccomp::Response;
use crate::task::Task;
use crate::trace;

/// Whether a root-relative path is a synthetic /proc or /sys file (or dir).
pub fn is_virtual(resolved: &str) -> bool {
    resolved == "proc" || resolved.starts_with("proc/") || resolved == "sys" || resolved.starts_with("sys/")
}

/// `openat` on a synthetic path: generate the content and install a MemFile.
pub fn open_path(
    k: &Kernel,
    t: &Task,
    resolved: &str,
    flags: u32,
    _mode: u32,
) -> Response {
    let _ = k;
    // Writes to /proc are refused (EACCES); O_TRUNC is a no-op on stubs.
    let accmode = flags & 0o3;
    if accmode != libc::O_RDONLY as u32 && accmode != (libc::O_PATH as u32) {
        trace!("open({resolved}): /proc,/sys stubs are read-only -> EACCES");
        return Response::ReturnErrno(errno::EACCES);
    }
    let content = match generate(t, resolved) {
        Ok(c) => c,
        Err(e) => return Response::ReturnErrno(e),
    };
    let cloexec = flags & microvisor_abi::poll::O_CLOEXEC != 0;
    let fd = t.proc_.files.lock().unwrap().install_flags(
        FdEntry::MemFile(Arc::new(Mutex::new(MemFileState { content, offset: 0, writable: false }))),
        cloexec,
        0,
    );
    Response::ReturnValue(i64::from(fd))
}

/// `newfstatat` on a synthetic path: fabricate a regular-file stat.
pub fn stat_path(t: &Task, resolved: &str, statbuf: u64) -> Response {
    // The bare mount points are directories (their enumeration is the
    // documented-unsupported part; stat must still succeed so `ls /` works).
    if resolved == "proc" || resolved == "sys" {
        // SAFETY: zeroed stat is a valid value to fill fields of.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        st.st_mode = libc::S_IFDIR as libc::mode_t | 0o555;
        st.st_nlink = 2;
        let bytes = unsafe {
            std::slice::from_raw_parts(&st as *const libc::stat as *const u8, size_of::<libc::stat>())
        };
        return match child_mem::write(t.mem_pid(), statbuf, bytes) {
            Ok(()) => Response::ReturnValue(0),
            Err(e) => Response::ReturnErrno(errno_of(&e)),
        };
    }
    let content = match generate(t, resolved) {
        Ok(c) => c,
        Err(e) => return Response::ReturnErrno(e),
    };
    // SAFETY: zeroed stat is a valid value to fill fields of.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    st.st_mode = libc::S_IFREG as libc::mode_t | 0o444;
    st.st_size = content.len() as i64;
    st.st_nlink = 1;
    let bytes = unsafe {
        std::slice::from_raw_parts(&st as *const libc::stat as *const u8, size_of::<libc::stat>())
    };
    match child_mem::write(t.mem_pid(), statbuf, bytes) {
        Ok(()) => Response::ReturnValue(0),
        Err(e) => Response::ReturnErrno(errno_of(&e)),
    }
}

/// `readlinkat` on a synthetic path (only `/proc/*/exe` is a link).
pub fn readlink_path(t: &Task, resolved: &str, buf: u64, bufsiz: u64) -> Response {
    if let Some(target) = exe_link_target(t, resolved) {
        let n = target.len().min(bufsiz as usize);
        return match child_mem::write(t.mem_pid(), buf, &target.as_bytes()[..n]) {
            Ok(()) => Response::ReturnValue(n as i64),
            Err(e) => Response::ReturnErrno(errno_of(&e)),
        };
    }
    Response::ReturnErrno(errno::EINVAL)
}

/// If `resolved` is `/proc/<x>/exe` (self or a sandbox pid), the target is
/// the task's virtual executable path.
fn exe_link_target(t: &Task, resolved: &str) -> Option<String> {
    let rest = resolved.strip_prefix("proc/")?;
    let name = rest.strip_suffix("/exe")?;
    if name == "self" {
        let exe = t.proc_.exe.lock().unwrap().clone();
        return (!exe.is_empty()).then_some(format!("/{exe}"));
    }
    let pid: i32 = name.parse().ok()?;
    (pid == t.real_tgid).then(|| format!("/{}", t.proc_.exe.lock().unwrap()))
}

/// Generate the content of a synthetic file. `Err` carries the errno
/// (ENOENT for unsupported names — mirroring a kernel without that entry).
fn generate(t: &Task, resolved: &str) -> Result<Vec<u8>, i32> {
    // /proc/self → the requesting task; /proc/<pid> → that sandbox task (we
    // only know our own — anything else is ESRCH-ish ENOENT).
    let (is_sys, body) = if let Some(b) = resolved.strip_prefix("sys/") {
        (true, b)
    } else if let Some(b) = resolved.strip_prefix("proc/") {
        (false, b)
    } else {
        return Err(errno::ENOENT);
    };

    if is_sys {
        return sys_generate(body);
    }

    // Machine-wide entries report the toy sandbox model, not host details.
    match body {
        "meminfo" => return Ok(format!(
            "MemTotal:       {} kB\n",
            t.proc_.mem.lock().unwrap().brk.arena().len / 1024
        ).into_bytes()),
        "cpuinfo" => return Ok(b"processor\t: 0\nmodel name\t: Microvisor x86_64\n".to_vec()),
        "mounts" => return Ok(b"rootfs / 9p rw 0 0\nproc /proc proc ro 0 0\nsysfs /sys sysfs ro 0 0\n".to_vec()),
        _ => {}
    }

    // Split "/proc/<who>/<what>".
    let (who, what) = match body.split_once('/') {
        Some((w, rest)) => (w, rest),
        None => {
            // Directory opens (opendir("/proc")) are not supported: the
            // stub set is file-oriented; ls /proc is beyond the milestone.
            return Err(errno::EISDIR);
        }
    };
    if who != "self" {
        let pid: i32 = who.parse().map_err(|_| errno::ENOENT)?;
        if pid != t.real_tgid {
            return Err(errno::ENOENT); // other host processes are invisible
        }
    }
    match what {
        "status" => Ok(status(t)),
        "stat" => Ok(stat(t)),
        "cmdline" => Ok(cmdline(t)),
        "exe" => Err(errno::EINVAL), // opened as a file: use readlink
        _ => Err(errno::ENOENT),
    }
}

/// `/proc/sys/kernel/*` identity strings (what uname would say if uname
/// were virtualized — it still CONTINUEs, so keep these consistent-ish).
fn sys_generate(body: &str) -> Result<Vec<u8>, i32> {
    match body {
        "kernel/ostype" => Ok(b"Linux\n".to_vec()),
        "kernel/osrelease" => Ok(b"5.15.0-microvisor\n".to_vec()),
        "kernel/version" => Ok(b"#1 SMP microvisor stage4\n".to_vec()),
        "kernel/hostname" => Ok(b"microvisor\n".to_vec()),
        _ => Err(errno::ENOENT),
    }
}

/// `/proc/<pid>/status` — the fields glibc and ps actually parse.
fn status(t: &Task) -> Vec<u8> {
    let exe = t.proc_.exe.lock().unwrap().clone();
    let argv = t.proc_.argv.lock().unwrap();
    let mut out = String::new();
    out.push_str(&format!("Name:\t{}\n", exe.rsplit('/').next().unwrap_or("?")));
    out.push_str(&format!("Pid:\t{}\n", t.real_tgid));
    out.push_str(&format!("PPid:\t{}\n", ppid_of(t.real_tgid).unwrap_or(0)));
    // Single-threaded reporting (thread support is minimal in Stage 4).
    out.push_str("Threads:\t1\n");
    out.push_str(&format!("SigQ:\t0/{}\n", i32::MAX));
    out.push_str("SigBlk:\t0000000000000000\n");
    out.push_str("SigIgn:\t0000000000000000\n");
    out.push_str("SigCgt:\t0000000000000000\n");
    out.push_str(&format!("CapEff:\t{:016x}\n", 0u64));
    out.push_str("VmSize:\t\t0 kB\nVmRSS:\t\t0 kB\n");
    drop(argv);
    out.into_bytes()
}

/// `/proc/<pid>/stat` — the one-line format; field 2 (comm) must not
/// contain spaces or the parsers break, so report the bare name.
fn stat(t: &Task) -> Vec<u8> {
    let exe = t.proc_.exe.lock().unwrap().clone();
    let name = exe.rsplit('/').next().unwrap_or("?");
    // pid (comm) state ppid pgrp session tty_nr tpgid flags ...
    format!(
        "{} ({}) {} {} {} 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
        t.real_tgid,
        name,
        state_char(t.real_tid),
        ppid_of(t.real_tgid).unwrap_or(0),
        host_pgid(t.real_tgid).unwrap_or(0),
    )
    .into_bytes()
}

/// `/proc/<pid>/cmdline` — NUL-separated argv.
fn cmdline(t: &Task) -> Vec<u8> {
    let argv = t.proc_.argv.lock().unwrap();
    let mut out = Vec::new();
    for a in argv.iter() {
        out.extend_from_slice(a.as_bytes());
        out.push(0);
    }
    out
}

fn state_char(tid: i32) -> char {
    let stat = std::fs::read_to_string(format!("/proc/{tid}/stat")).ok();
    match stat.and_then(|s| s.rsplit(')').next().and_then(|t| t.split_whitespace().next().and_then(|c| c.chars().next()))) {
        Some('Z') => 'Z',
        _ => 'S',
    }
}

fn ppid_of(tid: i32) -> Option<i32> {
    let stat = std::fs::read_to_string(format!("/proc/{tid}/stat")).ok()?;
    let tail = stat.rsplit(')').next()?;
    let mut fields = tail.split_whitespace();
    let _state = fields.next()?;
    fields.next()?.parse().ok()
}

fn host_pgid(tid: i32) -> Option<i32> {
    let stat = std::fs::read_to_string(format!("/proc/{tid}/stat")).ok()?;
    let tail = stat.rsplit(')').next()?;
    let mut fields = tail.split_whitespace();
    let _state = fields.next()?;
    let _ppid = fields.next()?;
    fields.next()?.parse().ok()
}
