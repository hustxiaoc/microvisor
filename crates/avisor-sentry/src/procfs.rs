//! Synthetic `/proc` and `/sys` — Stage 4's pseudo-filesystem stubs.
//!
//! Real programs read a handful of `/proc` files to understand themselves:
//! `ps`, `top`, language runtimes, and shells all poke at `/proc/self/*`.
//! gVisor generates these from its kernel model
//! ([`pkg/sentry/fsimpl/procfs`](https://github.com/google/gvisor/tree/master/pkg/sentry/fsimpl/procfs));
//! Avisor synthesizes a static-but-plausible subset at **open time**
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

use avisor_abi::errno;

use crate::child_mem;
use crate::fs::{FdEntry, MemFileState, SynthKind};
use crate::handlers::{errno_of, Kernel};
use crate::seccomp::Response;
use crate::task::Task;
use crate::trace;

/// `openat` on a synthetic FILE: generate the content and install a MemFile.
/// (Directories are installed as `FdEntry::SynthDir` by the caller.)
pub fn open_path(
    k: &Kernel,
    t: &Task,
    kind: SynthKind,
    rel: &str,
    flags: u32,
    _mode: u32,
) -> Response {
    // Writes to /proc are refused (EACCES); O_TRUNC is a no-op on stubs.
    let accmode = flags & 0o3;
    if accmode != libc::O_RDONLY as u32 && accmode != (libc::O_PATH as u32) {
        trace!("open({kind:?}/{rel}): /proc,/sys stubs are read-only -> EACCES");
        return Response::ReturnErrno(errno::EACCES);
    }
    let content = match generate(k, t, kind, rel) {
        Ok(c) => c,
        Err(e) => return Response::ReturnErrno(e),
    };
    let cloexec = flags & avisor_abi::poll::O_CLOEXEC != 0;
    let fd = t.proc_.files.lock().unwrap().install_flags(
        FdEntry::MemFile(Arc::new(Mutex::new(MemFileState { content, offset: 0, writable: false }))),
        cloexec,
        0,
    );
    Response::ReturnValue(i64::from(fd))
}

/// `newfstatat` on a synthetic path: a directory stat for directories, a
/// regular-file stat for files, a char-device stat for /dev nodes.
pub fn stat_path(k: &Kernel, t: &Task, kind: SynthKind, rel: &str, statbuf: u64) -> Response {
    let st = match stat_of(k, t, kind, rel) {
        Ok(st) => st,
        Err(e) => return Response::ReturnErrno(e),
    };
    let bytes = unsafe {
        std::slice::from_raw_parts(&st as *const libc::stat as *const u8, size_of::<libc::stat>())
    };
    match child_mem::write(t.mem_pid(), statbuf, bytes) {
        Ok(()) => Response::ReturnValue(0),
        Err(e) => Response::ReturnErrno(errno_of(&e)),
    }
}

/// The `struct stat` for a synthetic path (shared by `newfstatat` above and
/// `statx` in `crate::fsops`).
///
/// # Errors
/// `ENOENT` for paths that do not exist in the synthetic filesystem.
pub(crate) fn stat_of(k: &Kernel, t: &Task, kind: SynthKind, rel: &str) -> Result<libc::stat, i32> {
    // SAFETY: zeroed stat is a valid value to fill fields of.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if is_dir(kind, rel) {
        st.st_mode = libc::S_IFDIR as libc::mode_t | 0o555;
        st.st_nlink = 2;
    } else if kind == SynthKind::Proc && rel.ends_with("/exe") {
        // /proc/*/exe is a symlink; lstat reports the link itself (stat
        // follows it earlier, in the VFS resolver).
        st.st_mode = libc::S_IFLNK as libc::mode_t | 0o777;
        st.st_nlink = 1;
        st.st_size = t.proc_.exe.lock().unwrap().len() as i64;
    } else if kind == SynthKind::Dev {
        // /dev/null, /dev/zero, /dev/tty are character devices.
        if !matches!(rel, "null" | "zero" | "tty") {
            return Err(errno::ENOENT);
        }
        st.st_mode = libc::S_IFCHR as libc::mode_t | 0o666;
        st.st_nlink = 1;
    } else {
        let content = generate(k, t, kind, rel)?;
        st.st_mode = libc::S_IFREG as libc::mode_t | 0o444;
        st.st_size = content.len() as i64;
        st.st_nlink = 1;
    }
    Ok(st)
}

/// `readlinkat` on a synthetic path (only `/proc/*/exe` is a link).
pub fn readlink_path(
    k: &Kernel,
    t: &Task,
    kind: SynthKind,
    rel: &str,
    buf: u64,
    bufsiz: u64,
) -> Response {
    if kind == SynthKind::Proc
        && let Some(target) = exe_link_target(k, t, rel)
    {
        let n = target.len().min(bufsiz as usize);
        return match child_mem::write(t.mem_pid(), buf, &target.as_bytes()[..n]) {
            Ok(()) => Response::ReturnValue(n as i64),
            Err(e) => Response::ReturnErrno(errno_of(&e)),
        };
    }
    Response::ReturnErrno(errno::EINVAL)
}

/// If `rel` is `<x>/exe` (self or a sandbox pid), the target is the task's
/// virtual executable path.
fn exe_link_target(k: &Kernel, t: &Task, rel: &str) -> Option<String> {
    let name = rel.strip_suffix("/exe")?;
    let target = process_for_name(k, t, name)?;
    let exe = target.proc_.exe.lock().unwrap().clone();
    (!exe.is_empty()).then_some(format!("/{exe}"))
}

/// Generate the content of a synthetic file. `Err` carries the errno
/// (ENOENT for unsupported names — mirroring a kernel without that entry).
fn generate(k: &Kernel, t: &Task, kind: SynthKind, rel: &str) -> Result<Vec<u8>, i32> {
    if kind == SynthKind::Sys {
        return sys_generate(k, rel);
    }
    if kind != SynthKind::Proc {
        return Err(errno::ENOENT);
    }

    // Machine-wide entries report the toy sandbox model, not host details.
    match rel {
        "meminfo" => return Ok(format!(
            "MemTotal:       {} kB\n",
            t.proc_.mem.lock().unwrap().brk.arena().len / 1024
        ).into_bytes()),
        "cpuinfo" => return Ok(b"processor\t: 0\nmodel name\t: Avisor x86_64\n".to_vec()),
        // Stage 16: the real virtual mount table, not a hard-coded sketch.
        "mounts" => return Ok(mounts(k)),
        // /proc/sys/kernel/*: the container's live UTS identity (the same
        // source uname reads — one truth, like a real UTS namespace).
        "sys/kernel/hostname" => {
            return Ok(format!("{}\n", k.identity.read().unwrap().hostname).into_bytes());
        }
        "sys/kernel/domainname" => {
            return Ok(format!("{}\n", k.identity.read().unwrap().domainname).into_bytes());
        }
        "sys/kernel/ostype" => return Ok(b"Linux\n".to_vec()),
        "sys/kernel/osrelease" => return Ok(b"5.15.avisor\n".to_vec()),
        "sys/kernel/version" => return Ok(b"#1 avisor stage5\n".to_vec()),
        _ => {}
    }

    // Split "<who>/<what>".
    let (who, what) = match rel.split_once('/') {
        Some((w, rest)) => (w, rest),
        None => return Err(errno::ENOENT),
    };
    let target = process_for_name(k, t, who).ok_or(errno::ENOENT)?;
    match what {
        "status" => Ok(status(&target)),
        "stat" => Ok(stat(k, &target)),
        "cmdline" => Ok(cmdline(&target)),
        "exe" => Err(errno::EINVAL), // opened as a file: use readlink
        _ => Err(errno::ENOENT),
    }
}

/// `/proc/mounts` from the actual virtual mount table (Stage 16): one
/// `source point fstype opts 0 0` line per mount, longest-prefix order (the
/// table's own order), like the kernel lists a mount namespace.
fn mounts(k: &Kernel) -> Vec<u8> {
    let vfs = k.vfs.read().unwrap();
    let mut out = String::new();
    for (point, fstype, readonly) in vfs.entries() {
        let source = match fstype {
            "9p" => "rootfs",
            "proc" => "proc",
            "sysfs" => "sysfs",
            "tmpfs" => "tmpfs",
            "bind" => "container",
            _ => "devfs",
        };
        let opts = if readonly { "ro" } else { "rw" };
        out.push_str(&format!("{source} {point} {fstype} {opts} 0 0\n"));
    }
    out.into_bytes()
}

/// `/sys/kernel/*` identity strings — the same live container identity the
/// uname syscall reports (Stage 16 unified the previously hard-coded copy).
fn sys_generate(k: &Kernel, body: &str) -> Result<Vec<u8>, i32> {
    match body {
        "kernel/ostype" => Ok(b"Linux\n".to_vec()),
        "kernel/osrelease" => Ok(b"5.15.avisor\n".to_vec()),
        "kernel/version" => Ok(b"#1 avisor stage5\n".to_vec()),
        "kernel/hostname" => Ok(format!("{}\n", k.identity.read().unwrap().hostname).into_bytes()),
        _ => Err(errno::ENOENT),
    }
}

/// `/proc/<pid>/status` — the fields glibc and ps actually parse.
fn status(t: &Task) -> Vec<u8> {
    let exe = t.proc_.exe.lock().unwrap().clone();
    let argv = t.proc_.argv.lock().unwrap();
    let mut out = String::new();
    out.push_str(&format!("Name:\t{}\n", exe.rsplit('/').next().unwrap_or("?")));
    out.push_str(&format!("Tgid:\t{}\n", t.virtual_tgid));
    out.push_str(&format!("Pid:\t{}\n", t.virtual_tgid));
    out.push_str(&format!("PPid:\t{}\n", t.virtual_parent_tgid));
    // Stage 17: the virtual credentials, in the kernel's r/e/s/fs order —
    // `ps -o user`, systemd, and friends read these.
    {
        let c = t.proc_.creds.lock().unwrap();
        out.push_str(&format!("Uid:\t{}\t{}\t{}\t{}\n", c.ruid, c.euid, c.suid, c.fsuid));
        out.push_str(&format!("Gid:\t{}\t{}\t{}\t{}\n", c.rgid, c.egid, c.sgid, c.fsgid));
        let groups: Vec<String> = c.groups.iter().map(u32::to_string).collect();
        out.push_str(&format!("Groups:\t{}\n", groups.join("\t")));
    }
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
fn stat(k: &Kernel, t: &Task) -> Vec<u8> {
    let exe = t.proc_.exe.lock().unwrap().clone();
    let name = exe.rsplit('/').next().unwrap_or("?");
    // pid (comm) state ppid pgrp session tty_nr tpgid flags ...
    format!(
        "{} ({}) {} {} {} 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
        t.virtual_tgid,
        name,
        state_char(t.real_tid),
        t.virtual_parent_tgid,
        virtual_pgid(k, t),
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

fn process_for_name(k: &Kernel, caller: &Task, name: &str) -> Option<Arc<Task>> {
    if name == "self" {
        return k
            .tasks
            .lock()
            .unwrap()
            .get_virtual_process(caller.virtual_tgid);
    }
    let pid = name.parse::<i32>().ok()?;
    k.tasks.lock().unwrap().get_virtual_process(pid)
}

fn virtual_pgid(k: &Kernel, t: &Task) -> i32 {
    let Some(real_pgid) = host_pgid(t.real_tgid) else {
        return 0;
    };
    k.tasks
        .lock()
        .unwrap()
        .all_tasks()
        .into_iter()
        .find(|task| task.is_guest_visible() && task.real_tgid == real_pgid)
        .map_or(0, |task| task.virtual_tgid)
}

fn host_pgid(tid: i32) -> Option<i32> {
    let stat = std::fs::read_to_string(format!("/proc/{tid}/stat")).ok()?;
    let tail = stat.rsplit(')').next()?;
    let mut fields = tail.split_whitespace();
    let _state = fields.next()?;
    let _ppid = fields.next()?;
    fields.next()?.parse().ok()
}

// ---------------------------------------------------------------------------
// Stage 8: enumerable synthetic directories
// ---------------------------------------------------------------------------

/// The kind of one directory entry, for `d_type` in getdents64 records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    /// A regular file.
    File,
    /// A directory.
    Dir,
    /// A symlink.
    Link,
    /// A character device.
    Chr,
}

impl EntryKind {
    /// The `d_type` byte (`linux_dirent64.d_type`, DT_* from dirent.h).
    pub fn d_type(self) -> u8 {
        match self {
            EntryKind::File => 8,  // DT_REG
            EntryKind::Dir => 4,   // DT_DIR
            EntryKind::Link => 10, // DT_LNK
            EntryKind::Chr => 2,   // DT_CHR
        }
    }
}

/// Serialize directory entries as `linux_dirent64` records starting at the
/// resume cookie `*offset` (the index of the next entry), updating it past
/// the last emitted record. Records: d_ino u64, d_off i64, d_reclen u16,
/// d_type u8, d_name NUL-padded to an 8-byte boundary.
pub fn dirent_records(
    entries: &[(String, EntryKind)],
    offset: &mut u64,
    _count: usize,
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut idx = *offset as usize;
    while idx < entries.len() {
        let (name, kind) = &entries[idx];
        let reclen = (19 + name.len() + 1 + 7) & !7;
        let mut rec = vec![0u8; reclen];
        // d_ino: a stable fake (index + 1); d_off: the next cookie.
        rec[0..8].copy_from_slice(&((idx + 1) as u64).to_le_bytes());
        rec[8..16].copy_from_slice(&((idx + 2) as i64).to_le_bytes());
        rec[16..18].copy_from_slice(&(reclen as u16).to_le_bytes());
        rec[18] = kind.d_type();
        rec[19..19 + name.len()].copy_from_slice(name.as_bytes());
        out.extend_from_slice(&rec);
        idx += 1;
    }
    *offset = idx as u64;
    out
}

/// Is the mount-relative path a synthetic DIRECTORY in this filesystem?
pub fn is_dir(kind: SynthKind, rel: &str) -> bool {
    match kind {
        SynthKind::Proc => {
            rel.is_empty() || rel == "self" || rel == "sys" || rel == "sys/kernel" || rel.parse::<i32>().is_ok()
        }
        SynthKind::Sys => rel.is_empty() || rel == "kernel",
        SynthKind::Dev => rel.is_empty(),
    }
}

/// The entries of one synthetic directory (for `getdents64`). `self` in
/// /proc aliases the calling task's pid directory, like Linux.
///
/// # Errors
/// `ENOENT` for paths that are not directories (or do not exist).
pub fn dir_entries(
    k: &Kernel,
    t: &Task,
    kind: SynthKind,
    rel: &str,
) -> Result<Vec<(String, EntryKind)>, i32> {
    match kind {
        SynthKind::Proc => {
            if rel.is_empty() {
                let mut entries = vec![
                    ("cpuinfo".into(), EntryKind::File),
                    ("meminfo".into(), EntryKind::File),
                    ("mounts".into(), EntryKind::File),
                    ("self".into(), EntryKind::Dir),
                    ("sys".into(), EntryKind::Dir),
                ];
                let mut pids: Vec<i32> = k
                    .tasks
                    .lock()
                    .unwrap()
                    .all_tasks()
                    .into_iter()
                    .filter(|task| {
                        task.is_guest_visible() && task.virtual_tid == task.virtual_tgid
                    })
                    .map(|task| task.virtual_tgid)
                    .collect();
                pids.sort_unstable();
                pids.dedup();
                entries.extend(
                    pids.into_iter()
                        .map(|pid| (pid.to_string(), EntryKind::Dir)),
                );
                return Ok(entries);
            }
            // /proc/sys and /proc/sys/kernel (Stage 16: the UTS identity).
            if rel == "sys" {
                return Ok(vec![("kernel".into(), EntryKind::Dir)]);
            }
            if rel == "sys/kernel" {
                return Ok(vec![
                    ("hostname".into(), EntryKind::File),
                    ("domainname".into(), EntryKind::File),
                    ("ostype".into(), EntryKind::File),
                    ("osrelease".into(), EntryKind::File),
                    ("version".into(), EntryKind::File),
                ]);
            }
            process_for_name(k, t, rel).ok_or(errno::ENOENT)?;
            Ok(vec![
                ("status".into(), EntryKind::File),
                ("stat".into(), EntryKind::File),
                ("cmdline".into(), EntryKind::File),
                ("exe".into(), EntryKind::Link),
            ])
        }
        SynthKind::Sys => {
            if rel.is_empty() {
                return Ok(vec![("kernel".into(), EntryKind::Dir)]);
            }
            if rel == "kernel" {
                return Ok(vec![
                    ("ostype".into(), EntryKind::File),
                    ("osrelease".into(), EntryKind::File),
                    ("version".into(), EntryKind::File),
                    ("hostname".into(), EntryKind::File),
                ]);
            }
            Err(errno::ENOENT)
        }
        SynthKind::Dev => {
            if rel.is_empty() {
                return Ok(vec![
                    ("null".into(), EntryKind::Chr),
                    ("zero".into(), EntryKind::Chr),
                    ("tty".into(), EntryKind::Chr),
                ]);
            }
            Err(errno::ENOENT)
        }
    }
}
