//! The Stage 5 misc sweep: process introspection, credentials, scheduling,
//! capabilities, and rlimits — the long tail of the syscall ABI that
//! everyday programs touch at startup.
//!
//! **The common theme.** None of these calls manage real resources in the
//! sandbox: they answer *identity* questions (`uname`, `getcpu`,
//! `sched_getscheduler`), *policy* questions (`getpriority`, `capget`,
//! rlimits), or *tuning* requests the sandbox cannot honor (`setpriority`,
//! `sched_setaffinity`). gVisor answers the identity questions from its own
//! state ([`pkg/sentry/syscalls/linux/sys_info.go`](https://github.com/google/gvisor/blob/master/pkg/sentry/syscalls/linux/sys_info.go),
//! `sys_sched.go`) and accepts tuning as no-ops — we do the same, with one
//! deliberate divergence: our rlimits are a *stored fiction* (get/set
//! round-trips work; nothing enforces them), where gVisor enforces a few
//! (NOFILE). Enforcing NOFILE would mean policing every `install` in the
//! fd table — noted as future work in the stage document.
//!
//! **Credentials.** The sandbox shares the Sentry's real uid/gid (no user
//! namespace). The `set*id` family therefore accepts exactly one honest
//! answer: the current real id (a no-op, which Linux also allows) — anything
//! else is `EPERM`, the same answer an unprivileged native process gets.
//! `getgroups`/`setgroups` CONTINUE: the real kernel's answer (real groups,
//! `EPERM` for non-root) is precisely the sandbox's situation.

use avisor_abi::errno;
use std::sync::atomic::Ordering;

use crate::child_mem;
use crate::handlers::{Kernel, errno_of};
use crate::seccomp::Response;
use crate::task::Task;
use crate::trace;

/// `struct utsname` field width (including the NUL).
const UTS_LEN: usize = 65;

/// `uname(buf)` — the sandbox's identity. The nodename/domainname come from
/// the container's UTS identity (Stage 16: `--hostname`/`--domainname`,
/// mutable via `sethostname`); sysname/release are ours; the kernel release
/// stays honest-ish (we run on a 5.x host) without leaking the exact host
/// build.
pub fn sys_uname(k: &Kernel, t: &Task, buf: u64) -> Response {
    let (nodename, domainname) = {
        let id = k.identity.read().unwrap();
        (id.hostname.clone(), id.domainname.clone())
    };
    let mut out = [0u8; 6 * UTS_LEN];
    let put = |out: &mut [u8], i: usize, s: &str| {
        let b = s.as_bytes();
        let n = b.len().min(UTS_LEN - 1);
        out[i * UTS_LEN..i * UTS_LEN + n].copy_from_slice(&b[..n]);
    };
    put(&mut out, 0, "avisor"); // sysname
    put(&mut out, 1, &nodename); // nodename: the container's UTS hostname
    put(&mut out, 2, "5.15.avisor"); // release
    put(&mut out, 3, "#1 avisor stage5"); // version
    put(&mut out, 4, "x86_64"); // machine
    put(&mut out, 5, &domainname); // domainname
    match child_mem::write(t.mem_pid(), buf, &out) {
        Ok(()) => Response::ReturnValue(0),
        Err(e) => Response::ReturnErrno(errno_of(&e)),
    }
}

/// `sethostname(name, len)` / `setdomainname(name, len)` — Stage 16: update
/// the container's virtual UTS identity. Natively these need CAP_SYS_ADMIN
/// over the UTS namespace; the sandbox's identity is Sentry state, so the
/// only checks are the kernel's length limits (`man 2 sethostname`: 64
/// bytes, no NUL requirement). `domain` selects the domainname variant.
pub fn sys_sethostname(k: &Kernel, t: &Task, name: u64, len: u64, domain: bool) -> Response {
    let len = len as i64;
    if !(0..=64).contains(&len) {
        return Response::ReturnErrno(errno::EINVAL);
    }
    let bytes = match child_mem::read(t.mem_pid(), name, len as u64) {
        Ok(b) => b,
        Err(e) => return Response::ReturnErrno(errno_of(&e)),
    };
    // The kernel stores arbitrary bytes; hostnames are not NUL-terminated.
    // We keep them as lossy UTF-8 — every consumer (uname, procfs) renders
    // text anyway.
    let value = String::from_utf8_lossy(&bytes).into_owned();
    let mut id = k.identity.write().unwrap();
    if domain {
        id.domainname = value;
    } else {
        id.hostname = value;
    }
    drop(id);
    trace!(
        "{} -> ok (container identity updated)",
        if domain {
            "setdomainname"
        } else {
            "sethostname"
        }
    );
    Response::ReturnValue(0)
}

/// `sysinfo(info)` — uptime from the virtual clock, memory totals derived
/// from the host's `/proc/meminfo` (the sandbox *does* share the host's
/// RAM; pretending otherwise would be less honest), process count from the
/// task table.
pub fn sys_sysinfo(k: &Kernel, t: &Task, info: u64) -> Response {
    let uptime = (k.clocks.uptime_ns() / 1_000_000_000) as u64;
    let (total, avail) = host_mem_kb();
    let procs = k.tasks.lock().unwrap().tids().len() as u16;
    // struct sysinfo (x86_64): uptime@0, loads[3]@8, totalram@32, freeram@40,
    // sharedram@48, bufferram@56, totalswap@64, freeswap@72, procs@80 (u16),
    // pad@82, totalhigh@88, freehigh@96, mem_unit@104, _f@108..112.
    let mut out = [0u8; 112];
    let put64 =
        |o: &mut [u8], off: usize, v: u64| o[off..off + 8].copy_from_slice(&v.to_le_bytes());
    put64(&mut out, 0, uptime);
    put64(&mut out, 32, total * 1024);
    put64(&mut out, 40, avail * 1024);
    out[80..82].copy_from_slice(&procs.to_le_bytes());
    out[104..108].copy_from_slice(&1u32.to_le_bytes()); // mem_unit = 1 byte
    match child_mem::write(t.mem_pid(), info, &out) {
        Ok(()) => Response::ReturnValue(0),
        Err(e) => Response::ReturnErrno(errno_of(&e)),
    }
}

/// (MemTotal, MemAvailable) in KiB from the host; zeroes on parse failure.
fn host_mem_kb() -> (u64, u64) {
    let Ok(text) = std::fs::read_to_string("/proc/meminfo") else {
        return (0, 0);
    };
    let mut total = 0;
    let mut avail = 0;
    for line in text.lines() {
        let mut it = line.split_whitespace();
        match it.next() {
            Some("MemTotal:") => total = it.next().and_then(|v| v.parse().ok()).unwrap_or(0),
            Some("MemAvailable:") => avail = it.next().and_then(|v| v.parse().ok()).unwrap_or(0),
            _ => {}
        }
    }
    (total, avail)
}

// ---------------------------------------------------------------------------
// rlimits
// ---------------------------------------------------------------------------

/// `RLIM_INFINITY` on x86_64.
const RLIM_INFINITY: u64 = u64::MAX;

/// Default (soft, hard) per resource id; unknown ids are infinity.
fn default_rlimit(res: u32) -> [u64; 2] {
    match res {
        2 => [RLIM_INFINITY, RLIM_INFINITY],   // DATA
        3 => [8 * 1024 * 1024, RLIM_INFINITY], // STACK (8 MiB, like a shell)
        4 => [0, RLIM_INFINITY],               // CORE
        6 => [RLIM_INFINITY, RLIM_INFINITY],   // NPROC
        // Avisor's descriptors are Sentry objects, not host descriptors.
        // Keep the hard limit equal to the 1024 soft limit: GnuPG helper
        // hygiene closes every number through rlim_max on platforms where
        // it cannot safely use a host close_range. Advertising Linux's
        // common 1,048,576 hard limit would turn one helper launch into a
        // million intercepted close(2) calls without increasing the virtual
        // table's useful capacity.
        7 => [1024, 1024],           // NOFILE
        8 => [64 * 1024, 64 * 1024], // MEMLOCK
        12 => [819200, 819200],      // MSGQUEUE
        13 => [0, 0],                // NICE
        14 => [0, 0],                // RTPRIO
        _ => [RLIM_INFINITY, RLIM_INFINITY],
    }
}

/// Current (soft, hard) for one resource in this process.
fn rlimit_of(t: &Task, res: u32) -> [u64; 2] {
    t.proc_
        .rlimits
        .lock()
        .unwrap()
        .get(&res)
        .copied()
        .unwrap_or_else(|| default_rlimit(res))
}

/// `prlimit64(pid, res, new, old)` — the virtual rlimit table. `pid` must be
/// 0 or the caller (cross-process limits are out of scope — ESRCH, which is
/// also what Linux says for a pid that does not exist).
pub fn sys_prlimit64(k: &Kernel, t: &Task, pid: u64, res: u64, new: u64, old: u64) -> Response {
    let pid = pid as u32 as i32;
    if pid != 0 && k.tasks.lock().unwrap().get_virtual_process(pid).is_none() {
        return Response::ReturnErrno(errno::ESRCH);
    }
    let res = res as u32;
    if new != 0 {
        let raw = match child_mem::read(t.mem_pid(), new, 16) {
            Ok(b) => b,
            Err(e) => return Response::ReturnErrno(errno_of(&e)),
        };
        let cur = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        let max = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        if cur > max {
            return Response::ReturnErrno(errno::EINVAL);
        }
        t.proc_.rlimits.lock().unwrap().insert(res, [cur, max]);
    }
    if old != 0 {
        let [cur, max] = rlimit_of(t, res);
        let mut raw = [0u8; 16];
        raw[0..8].copy_from_slice(&cur.to_le_bytes());
        raw[8..16].copy_from_slice(&max.to_le_bytes());
        if let Err(e) = child_mem::write(t.mem_pid(), old, &raw) {
            return Response::ReturnErrno(errno_of(&e));
        }
    }
    Response::ReturnValue(0)
}

/// `getrlimit(res, old)` — `prlimit64(0, res, 0, old)`.
pub fn sys_getrlimit(t: &Task, res: u64, old: u64) -> Response {
    let [cur, max] = rlimit_of(t, res as u32);
    let mut raw = [0u8; 16];
    raw[0..8].copy_from_slice(&cur.to_le_bytes());
    raw[8..16].copy_from_slice(&max.to_le_bytes());
    match child_mem::write(t.mem_pid(), old, &raw) {
        Ok(()) => Response::ReturnValue(0),
        Err(e) => Response::ReturnErrno(errno_of(&e)),
    }
}

/// `setrlimit(res, new)` — `prlimit64(0, res, new, 0)`.
pub fn sys_setrlimit(t: &Task, res: u64, new: u64) -> Response {
    let raw = match child_mem::read(t.mem_pid(), new, 16) {
        Ok(b) => b,
        Err(e) => return Response::ReturnErrno(errno_of(&e)),
    };
    let cur = u64::from_le_bytes(raw[0..8].try_into().unwrap());
    let max = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    if cur > max {
        return Response::ReturnErrno(errno::EINVAL);
    }
    t.proc_
        .rlimits
        .lock()
        .unwrap()
        .insert(res as u32, [cur, max]);
    Response::ReturnValue(0)
}

// ---------------------------------------------------------------------------
// prctl
// ---------------------------------------------------------------------------

/// `prctl(option, a2, a3, a4, a5)` — the handled subset; everything else is
/// `EINVAL` (the kernel's answer for an unknown option).
pub fn sys_prctl(t: &Task, option: u64, a2: u64) -> Response {
    match option as i32 {
        // PR_GET_DUMPABLE: report the default (1); PR_SET_DUMPABLE accepts
        // the valid values and stores nothing (documented no-op).
        3 => Response::ReturnValue(1),
        4 if (0..=2).contains(&(a2 as i64)) => Response::ReturnValue(0),
        4 => Response::ReturnErrno(errno::EINVAL),
        // PR_GET_KEEPCAPS / PR_SET_KEEPCAPS: Linux exposes a per-thread
        // boolean controlling whether permitted capabilities survive a
        // uid transition away from zero. Avisor grants no capabilities yet,
        // but stores the flag so capability-aware startup code observes the
        // same state machine. Linux accepts only exact values 0 and 1.
        7 => Response::ReturnValue(i64::from(t.keepcaps.load(Ordering::Relaxed))),
        8 if a2 <= 1 => {
            t.keepcaps.store(a2 == 1, Ordering::Relaxed);
            Response::ReturnValue(0)
        }
        8 => Response::ReturnErrno(errno::EINVAL),
        // PR_SET_NAME: 16 bytes, NUL-padded, into the task's comm.
        15 => {
            let name = match child_mem::read(t.mem_pid(), a2, 16) {
                Ok(b) => b,
                Err(e) => return Response::ReturnErrno(errno_of(&e)),
            };
            let mut comm = [0u8; 16];
            let n = name.iter().position(|&b| b == 0).unwrap_or(16);
            comm[..n].copy_from_slice(&name[..n]);
            *t.comm.lock().unwrap() = comm;
            Response::ReturnValue(0)
        }
        // PR_GET_NAME: read comm back, NUL-padded.
        16 => {
            let comm = *t.comm.lock().unwrap();
            match child_mem::write(t.mem_pid(), a2, &comm) {
                Ok(()) => Response::ReturnValue(0),
                Err(e) => Response::ReturnErrno(errno_of(&e)),
            }
        }
        // PR_GET_SECCOMP: 2 = a filter is installed (true — ours).
        21 => Response::ReturnValue(2),
        // PR_CAPBSET_READ: 1 for every valid capability (bounding set is
        // full; the process simply holds none — see capget).
        23 if (0..=40).contains(&(a2 as i64)) => Response::ReturnValue(1),
        23 => Response::ReturnErrno(errno::EINVAL),
        // PR_CAPBSET_DROP needs CAP_SETPCAP; the sandbox has none.
        24 => Response::ReturnErrno(errno::EPERM),
        // PR_SET_NO_NEW_PRIVS is already in force; PR_GET reports it.
        38 => Response::ReturnValue(0),
        39 => Response::ReturnValue(1),
        other => {
            trace!("prctl({other}) -> EINVAL");
            Response::ReturnErrno(errno::EINVAL)
        }
    }
}

// ---------------------------------------------------------------------------
// scheduling / capabilities / priority
// ---------------------------------------------------------------------------

/// `sched_getaffinity(pid, cpusetsize, mask)` — every online CPU. The return
/// value is the mask size in bytes, like the kernel's cpumask_size().
pub fn sys_sched_getaffinity(t: &Task, _pid: u64, cpusetsize: u64, mask: u64) -> Response {
    // SAFETY: sysconf cannot fail meaningfully; -1 → assume 1 CPU.
    let n = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
    let n = if n > 0 { n as usize } else { 1 };
    let bytes = n.div_ceil(64) * 8;
    if (cpusetsize as usize) < bytes {
        return Response::ReturnErrno(errno::EINVAL);
    }
    let mut out = vec![0u8; bytes];
    for cpu in 0..n {
        out[cpu / 8] |= 1 << (cpu % 8);
    }
    match child_mem::write(t.mem_pid(), mask, &out) {
        Ok(()) => Response::ReturnValue(bytes as i64),
        Err(e) => Response::ReturnErrno(errno_of(&e)),
    }
}

/// `sched_setaffinity(pid, cpusetsize, mask)` — validated no-op: an
/// all-zero mask is EINVAL (Linux), anything else is accepted and ignored
/// (the sandbox does not pin Sentry threads; documented).
pub fn sys_sched_setaffinity(t: &Task, _pid: u64, cpusetsize: u64, mask: u64) -> Response {
    if cpusetsize == 0 || cpusetsize > 1024 {
        return Response::ReturnErrno(errno::EINVAL);
    }
    let bytes = match child_mem::read(t.mem_pid(), mask, cpusetsize) {
        Ok(b) => b,
        Err(e) => return Response::ReturnErrno(errno_of(&e)),
    };
    if bytes.iter().all(|&b| b == 0) {
        return Response::ReturnErrno(errno::EINVAL);
    }
    Response::ReturnValue(0)
}

/// `sched_getparam(pid, param)` — SCHED_OTHER's only valid priority is 0.
pub fn sys_sched_getparam(t: &Task, _pid: u64, param: u64) -> Response {
    match child_mem::write(t.mem_pid(), param, &0i32.to_le_bytes()) {
        Ok(()) => Response::ReturnValue(0),
        Err(e) => Response::ReturnErrno(errno_of(&e)),
    }
}

/// `sched_setparam(pid, param)` — validate the priority is 0 (the only
/// legal SCHED_OTHER value), then no-op.
pub fn sys_sched_setparam(t: &Task, _pid: u64, param: u64) -> Response {
    match child_mem::read(t.mem_pid(), param, 4) {
        Ok(b) if i32::from_le_bytes(b[0..4].try_into().unwrap()) == 0 => Response::ReturnValue(0),
        Ok(_) => Response::ReturnErrno(errno::EINVAL),
        Err(e) => Response::ReturnErrno(errno_of(&e)),
    }
}

/// `sched_getscheduler(pid)` — SCHED_OTHER (0).
pub fn sys_sched_getscheduler() -> Response {
    Response::ReturnValue(0)
}

/// `sched_setscheduler(pid, policy, param)` — Linux returns the *previous*
/// policy; that is SCHED_OTHER for every sandbox task.
pub fn sys_sched_setscheduler() -> Response {
    Response::ReturnValue(0)
}

/// `capget(hdrp, datap)` — capabilities derive from the virtual euid
/// (Stage 17): root reports the full set effective+permitted (what a fresh
/// native root process holds), non-root reports none. Individual cap sets
/// are not tracked (see capset).
pub fn sys_capget(t: &Task, hdrp: u64, datap: u64) -> Response {
    let hdr = match child_mem::read(t.mem_pid(), hdrp, 8) {
        Ok(b) => b,
        Err(e) => return Response::ReturnErrno(errno_of(&e)),
    };
    let version = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
    let words = match version {
        0x1998_0330 => 3,               // _LINUX_CAPABILITY_VERSION_1
        0x2007_1026 | 0x2008_0522 => 6, // VERSION_2 / VERSION_3
        _ => return Response::ReturnErrno(errno::EINVAL),
    };
    let root = t.proc_.creds.lock().unwrap().is_root();
    let mut out = vec![0u8; words * 4];
    if root {
        // effective + permitted = CAP_FULL_SET (0..=40); inheritable stays 0.
        // v1: words [eff, perm, inh]; v2/v3: [eff_lo, perm_lo, inh_lo,
        // eff_hi, perm_hi, inh_hi] — caps 0..=40 span both halves.
        out[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
        out[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        if words == 6 {
            out[12..16].copy_from_slice(&0x1ffu32.to_le_bytes());
            out[16..20].copy_from_slice(&0x1ffu32.to_le_bytes());
        }
    }
    match child_mem::write(t.mem_pid(), datap, &out) {
        Ok(()) => Response::ReturnValue(0),
        Err(e) => Response::ReturnErrno(errno_of(&e)),
    }
}

/// `capset(hdrp, datap)` — accepted but not tracked (documented): root may
/// "set" anything (the set is derived from the euid at capget time), and a
/// non-root caller may only set the empty set — the pre-Stage-17 rule,
/// which is also what an unprivileged native process gets.
pub fn sys_capset(t: &Task, hdrp: u64, datap: u64) -> Response {
    let hdr = match child_mem::read(t.mem_pid(), hdrp, 8) {
        Ok(b) => b,
        Err(e) => return Response::ReturnErrno(errno_of(&e)),
    };
    let version = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
    let words = match version {
        0x1998_0330 => 3,
        0x2007_1026 | 0x2008_0522 => 6,
        _ => return Response::ReturnErrno(errno::EINVAL),
    };
    let data = match child_mem::read(t.mem_pid(), datap, words * 4) {
        Ok(b) => b,
        Err(e) => return Response::ReturnErrno(errno_of(&e)),
    };
    if data.iter().any(|&b| b != 0) && !t.proc_.creds.lock().unwrap().is_root() {
        return Response::ReturnErrno(errno::EPERM);
    }
    Response::ReturnValue(0)
}

/// `getcpu(cpu, node, cache)` — CPU 0, node 0 (the sandbox does not expose
/// topology; glibc uses this only as a scheduling hint).
pub fn sys_getcpu(t: &Task, cpu: u64, node: u64) -> Response {
    if cpu != 0
        && let Err(e) = child_mem::write(t.mem_pid(), cpu, &0u32.to_le_bytes())
    {
        return Response::ReturnErrno(errno_of(&e));
    }
    if node != 0
        && let Err(e) = child_mem::write(t.mem_pid(), node, &0u32.to_le_bytes())
    {
        return Response::ReturnErrno(errno_of(&e));
    }
    Response::ReturnValue(0)
}

/// `getpriority(which, who)` — 0 nice. The syscall ABI encodes the result
/// as `nice + 20` (a non-negative return, so -1 stays unambiguous); glibc
/// subtracts the 20 back off.
pub fn sys_getpriority() -> Response {
    Response::ReturnValue(20)
}

/// `setpriority(which, who, prio)` — accepts the valid range, changes
/// nothing (the Sentry does not renice sandbox threads; documented).
pub fn sys_setpriority(prio: u64) -> Response {
    if (prio as i64) < -20 || (prio as i64) > 19 {
        return Response::ReturnErrno(errno::EINVAL);
    }
    Response::ReturnValue(0)
}

// ---------------------------------------------------------------------------
// credentials (Stage 17: the virtual rootless-container model)
// ---------------------------------------------------------------------------
//
// Every handler below operates on `Process.creds` — the virtual identity the
// guest lives with (root by default). The host kernel never sees any of it:
// host-side operations keep the Sentry's real unprivileged ids, and the
// Gofer translates file ownership at the 9P boundary. The permission rules
// mirror `man 2 setuid`/`setreuid`/`setresuid` exactly, keyed on the virtual
// EFFECTIVE uid, so privilege-drop sequences (`setresuid(1000,1000,1000)`)
// behave like native — including losing the right to go back.

/// A u32 id argument; `-1` (u32::MAX) means "keep" throughout the set*id
/// family. (Native setuid treats (uid_t)-1 as an ordinary value for root;
/// we keep the lenient reading — divergence documented in the Stage 17 doc.)
fn id_arg(v: u64) -> Option<u32> {
    if v == u64::MAX || v as u32 == u32::MAX {
        None
    } else {
        Some(v as u32)
    }
}

/// Read one of the caller's credential snapshots, mutate under the lock.
fn with_creds<R>(t: &Task, f: impl FnOnce(&mut crate::task::Creds) -> R) -> R {
    f(&mut t.proc_.creds.lock().unwrap())
}

/// `getuid()`/`geteuid()`/`getgid()`/`getegid()` — the virtual ids.
pub fn sys_getid(t: &Task, which: IdWhich) -> Response {
    let c = t.proc_.creds.lock().unwrap();
    let v = match which {
        IdWhich::Ruid => c.ruid,
        IdWhich::Euid => c.euid,
        IdWhich::Rgid => c.rgid,
        IdWhich::Egid => c.egid,
    };
    Response::ReturnValue(i64::from(v))
}

/// Which id `sys_getid` reports.
pub enum IdWhich {
    /// Real uid.
    Ruid,
    /// Effective uid.
    Euid,
    /// Real gid.
    Rgid,
    /// Effective gid.
    Egid,
}

/// `getresuid(&r, &e, &s)` / `getresgid(&r, &e, &s)` — write the id triple.
pub fn sys_getresid(t: &Task, rp: u64, ep: u64, sp: u64, group: bool) -> Response {
    let c = t.proc_.creds.lock().unwrap();
    let (r, e, s) = if group {
        (c.rgid, c.egid, c.sgid)
    } else {
        (c.ruid, c.euid, c.suid)
    };
    for (ptr, val) in [(rp, r), (ep, e), (sp, s)] {
        if let Err(e) = child_mem::write(t.mem_pid(), ptr, &val.to_le_bytes()) {
            return Response::ReturnErrno(errno_of(&e));
        }
    }
    Response::ReturnValue(0)
}

/// `setuid(uid)` — `man 2 setuid`: root sets the whole triple (and fsuid);
/// a non-root caller may assume any of its ruid/euid/suid as euid.
pub fn sys_setuid(t: &Task, uid: u64) -> Response {
    let Some(uid) = id_arg(uid) else {
        return Response::ReturnValue(0);
    };
    with_creds(t, |c| {
        if c.is_root() {
            c.ruid = uid;
            c.euid = uid;
            c.suid = uid;
            c.fsuid = uid;
            Response::ReturnValue(0)
        } else if uid == c.ruid || uid == c.euid || uid == c.suid {
            c.euid = uid;
            c.fsuid = uid;
            Response::ReturnValue(0)
        } else {
            Response::ReturnErrno(errno::EPERM)
        }
    })
}

/// `setgid(gid)` — the group half of `setuid`.
pub fn sys_setgid(t: &Task, gid: u64) -> Response {
    let Some(gid) = id_arg(gid) else {
        return Response::ReturnValue(0);
    };
    with_creds(t, |c| {
        if c.is_root() {
            c.rgid = gid;
            c.egid = gid;
            c.sgid = gid;
            c.fsgid = gid;
            Response::ReturnValue(0)
        } else if gid == c.rgid || gid == c.egid || gid == c.sgid {
            c.egid = gid;
            c.fsgid = gid;
            Response::ReturnValue(0)
        } else {
            Response::ReturnErrno(errno::EPERM)
        }
    })
}

/// `setreuid(ruid, euid)` — `man 2 setreuid`: -1 keeps a field; non-root
/// may pick ruid from {r,e,s} and euid from {r,e,s}; the saved uid tracks
/// the effective uid when either field moved (the suid rule).
pub fn sys_setreuid(t: &Task, ruid: u64, euid: u64) -> Response {
    let (r, e) = (id_arg(ruid), id_arg(euid));
    with_creds(t, |c| {
        let old_ruid = c.ruid;
        let new_r = r.unwrap_or(c.ruid);
        let new_e = e.unwrap_or(c.euid);
        let allowed = c.is_root()
            || ([c.ruid, c.euid, c.suid].contains(&new_r)
                && [c.ruid, c.euid, c.suid].contains(&new_e));
        if !allowed {
            return Response::ReturnErrno(errno::EPERM);
        }
        c.ruid = new_r;
        c.euid = new_e;
        c.fsuid = new_e;
        if r.is_some() || new_e != old_ruid {
            c.suid = new_e;
        }
        Response::ReturnValue(0)
    })
}

/// `setregid(rgid, egid)` — the group half of `setreuid`.
pub fn sys_setregid(t: &Task, rgid: u64, egid: u64) -> Response {
    let (r, e) = (id_arg(rgid), id_arg(egid));
    with_creds(t, |c| {
        let old_rgid = c.rgid;
        let new_r = r.unwrap_or(c.rgid);
        let new_e = e.unwrap_or(c.egid);
        let allowed = c.is_root()
            || ([c.rgid, c.egid, c.sgid].contains(&new_r)
                && [c.rgid, c.egid, c.sgid].contains(&new_e));
        if !allowed {
            return Response::ReturnErrno(errno::EPERM);
        }
        c.rgid = new_r;
        c.egid = new_e;
        c.fsgid = new_e;
        if r.is_some() || new_e != old_rgid {
            c.sgid = new_e;
        }
        Response::ReturnValue(0)
    })
}

/// `setresuid(r, e, s)` — `man 2 setresuid`: -1 keeps a field; root sets
/// anything; a non-root caller may only shuffle values already in its
/// triple. fsuid follows the new euid.
pub fn sys_setresuid(t: &Task, r: u64, e: u64, s: u64) -> Response {
    let (r, e, s) = (id_arg(r), id_arg(e), id_arg(s));
    with_creds(t, |c| {
        let ok = |v: u32| c.is_root() || [c.ruid, c.euid, c.suid].contains(&v);
        if !ok(r.unwrap_or(c.ruid)) || !ok(e.unwrap_or(c.euid)) || !ok(s.unwrap_or(c.suid)) {
            return Response::ReturnErrno(errno::EPERM);
        }
        c.ruid = r.unwrap_or(c.ruid);
        c.euid = e.unwrap_or(c.euid);
        c.suid = s.unwrap_or(c.suid);
        c.fsuid = c.euid;
        Response::ReturnValue(0)
    })
}

/// `setresgid(r, e, s)` — the group half of `setresuid`.
pub fn sys_setresgid(t: &Task, r: u64, e: u64, s: u64) -> Response {
    let (r, e, s) = (id_arg(r), id_arg(e), id_arg(s));
    with_creds(t, |c| {
        let ok = |v: u32| c.is_root() || [c.rgid, c.egid, c.sgid].contains(&v);
        if !ok(r.unwrap_or(c.rgid)) || !ok(e.unwrap_or(c.egid)) || !ok(s.unwrap_or(c.sgid)) {
            return Response::ReturnErrno(errno::EPERM);
        }
        c.rgid = r.unwrap_or(c.rgid);
        c.egid = e.unwrap_or(c.egid);
        c.sgid = s.unwrap_or(c.sgid);
        c.fsgid = c.egid;
        Response::ReturnValue(0)
    })
}

/// `setfsuid(fsuid)` — `man 2 setfsuid`: ALWAYS succeeds and returns the
/// previous fsuid; a non-root caller may only switch among its r/e/s/fsuid.
pub fn sys_setfsuid(t: &Task, fsuid: u64) -> Response {
    let v = id_arg(fsuid);
    with_creds(t, |c| {
        let old = c.fsuid;
        if let Some(v) = v
            && (c.is_root() || [c.ruid, c.euid, c.suid, c.fsuid].contains(&v))
        {
            c.fsuid = v;
        }
        Response::ReturnValue(i64::from(old))
    })
}

/// `setfsgid(fsgid)` — the group half of `setfsuid`.
pub fn sys_setfsgid(t: &Task, fsgid: u64) -> Response {
    let v = id_arg(fsgid);
    with_creds(t, |c| {
        let old = c.fsgid;
        if let Some(v) = v
            && (c.is_root() || [c.rgid, c.egid, c.sgid, c.fsgid].contains(&v))
        {
            c.fsgid = v;
        }
        Response::ReturnValue(i64::from(old))
    })
}

/// `getgroups(size, list)` — `man 2 getgroups`: `size == 0` asks for the
/// count; a too-small buffer is EINVAL; otherwise the list is written.
pub fn sys_getgroups(t: &Task, size: u64, list: u64) -> Response {
    let groups = t.proc_.creds.lock().unwrap().groups.clone();
    let size = size as i64;
    if size < 0 {
        return Response::ReturnErrno(errno::EINVAL);
    }
    if size == 0 {
        return Response::ReturnValue(groups.len() as i64);
    }
    if (size as usize) < groups.len() {
        return Response::ReturnErrno(errno::EINVAL);
    }
    let mut out = Vec::with_capacity(groups.len() * 4);
    for g in &groups {
        out.extend_from_slice(&g.to_le_bytes());
    }
    match child_mem::write(t.mem_pid(), list, &out) {
        Ok(()) => Response::ReturnValue(groups.len() as i64),
        Err(e) => Response::ReturnErrno(errno_of(&e)),
    }
}

/// `setgroups(n, list)` — root only (`CAP_SETGID` natively); the list
/// replaces the supplementary groups verbatim.
pub fn sys_setgroups(t: &Task, n: u64, list: u64) -> Response {
    let n = n as i64;
    if !(0..=65536).contains(&n) {
        return Response::ReturnErrno(errno::EINVAL);
    }
    if !t.proc_.creds.lock().unwrap().is_root() {
        return Response::ReturnErrno(errno::EPERM);
    }
    let bytes = match child_mem::read(t.mem_pid(), list, n as u64 * 4) {
        Ok(b) => b,
        Err(e) => return Response::ReturnErrno(errno_of(&e)),
    };
    let groups: Vec<u32> = bytes
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .collect();
    t.proc_.creds.lock().unwrap().groups = groups;
    Response::ReturnValue(0)
}
