//! Tasks and processes — Stage 4's kernel object model.
//!
//! Up to Stage 3 the Sentry answered for exactly one sandboxed thread, so
//! the "kernel state" could live in one struct. Stage 4 runs *multi-process
//! programs*, and the model splits along the lines gVisor draws in
//! [`pkg/sentry/kernel`](https://github.com/google/gvisor/tree/master/pkg/sentry/kernel):
//!
//! - A **Process** is a Linux `mm + files + sighand` bundle: the toy memory
//!   model, the virtual fd table, and the virtual signal state. Processes
//!   are the unit of sharing: `clone(CLONE_VM)` shares the memory model,
//!   `clone(CLONE_FILES)` the fd table, `clone(CLONE_SIGHAND)` the signal
//!   table. Non-shared parts are deep-copied at fork time.
//! - A **Task** is one schedulable thread: a real kernel tid plus an `Arc`
//!   to its Process. Sandbox tasks are *real* host tasks (Stage 4 answers
//!   `clone` with `CONTINUE`, so the kernel does the real clone and pids are
//!   real — see the stage document for why virtual pids were rejected).
//!
//! ## The fork-snapshot protocol
//!
//! `clone`/`fork` must be CONTINUE'd, so the Sentry cannot observe the
//! child's pid from the syscall itself. Instead, at clone time the Sentry
//! snapshots the forking process's virtual state into [`TaskTable::pending`]
//! keyed by the parent tid. The child's *first* trapped syscall arrives with
//! its real tid; the Sentry reads the child's ppid from `/proc`, claims the
//! oldest snapshot for that parent (FIFO), and instantiates the Task.
//! Scheduling can reorder two children of one parent between the clone and
//! their first syscall — documented best-effort; gVisor does not have this
//! problem because its platform creates tasks synchronously.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64};
use std::sync::Mutex;

use avisor_abi::signal::{NSIG, SigAction, SigSet, sigaddset, sigdelset, sigismember};

use crate::fs::FdTable;
use crate::loader::LoadPlan;
use crate::mem::ToyMemory;

/// The virtual credentials of one sandbox process (Stage 17, rootless
/// container): what `getuid`/`getresuid`/`getgroups` report and what the
/// `set*id` family mutates. The host never sees these — every host
/// operation still runs with the Sentry's real (unprivileged) ids, and the
/// Gofer translates file ownership at the 9P boundary (real uid ↔ virtual
/// 0). Mirrors gVisor's `pkg/sentry/kernel/auth.Credentials`.
///
/// The id triples follow `man 2 credentials`: real, effective, saved-set —
/// plus the filesystem id (`setfsuid`) that file permission checks would
/// use natively.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Creds {
    /// Real user id.
    pub ruid: u32,
    /// Effective user id.
    pub euid: u32,
    /// Saved-set user id.
    pub suid: u32,
    /// Filesystem user id (`setfsuid`).
    pub fsuid: u32,
    /// Real group id.
    pub rgid: u32,
    /// Effective group id.
    pub egid: u32,
    /// Saved-set group id.
    pub sgid: u32,
    /// Filesystem group id (`setfsgid`).
    pub fsgid: u32,
    /// Supplementary groups (`getgroups`/`setgroups`).
    pub groups: Vec<u32>,
}

impl Creds {
    /// The default rootless-container identity: root in every field
    /// (`--user UID[:GID]` overrides). The supplementary group list starts
    /// as just the primary gid, like a fresh login.
    pub fn root(uid: u32, gid: u32) -> Self {
        Self {
            ruid: uid,
            euid: uid,
            suid: uid,
            fsuid: uid,
            rgid: gid,
            egid: gid,
            sgid: gid,
            fsgid: gid,
            groups: vec![gid],
        }
    }

    /// Does the process currently act with root privilege? The `set*id`
    /// family's permission checks key on the EFFECTIVE uid (`man 2 setuid`).
    pub fn is_root(&self) -> bool {
        self.euid == 0
    }
}

/// The unit of resource sharing: one Linux process as the Sentry models it.
///
/// Each field mirrors a `CLONE_*` shareable part of `task_struct`:
/// `mem` ↔ `mm_struct`, `files` ↔ `files_struct`, `signals` ↔
/// `sighand_struct` + signal state.
pub struct Process {
    /// The toy memory model for this address space (`CLONE_VM` shareable).
    pub mem: Mutex<ToyMemory>,
    /// The virtual fd table and cwd (`CLONE_FILES` shareable).
    pub files: Mutex<FdTable>,
    /// The virtual signal tables (`CLONE_SIGHAND` shareable).
    pub signals: Mutex<SignalState>,
    /// The executable's virtual path (what `/proc/self/exe` and the exec
    /// bookkeeping report).
    pub exe: Mutex<String>,
    /// argv of the current image (for `/proc/self/cmdline`).
    pub argv: Mutex<Vec<String>>,
    /// The process umask (`umask(2)`).
    pub umask: Mutex<u32>,
    /// Per-process rlimit overrides (`prlimit64`/`setrlimit`): resource →
    /// (soft, hard). Absent entries use the defaults in `crate::misc`.
    pub rlimits: Mutex<std::collections::BTreeMap<u32, [u64; 2]>>,
    /// The page-cache extents this process references (Stage 11): released
    /// on exit, inherited (refcounted) on fork.
    pub shared_refs: Mutex<Vec<crate::shared::CacheKey>>,
    /// Number of trampoline syscalls still expected during an in-process
    /// exec. While > 0, `mmap`/`mprotect`/`munmap` from this process's tasks
    /// are answered `CONTINUE` (the trampoline is mapping the new image and
    /// must not be fed arena addresses). Decrements to zero exactly when the
    /// trampoline finished; see `crate::exec`.
    pub exec_steps: AtomicI64,
    /// The virtual credentials (Stage 17, rootless container): what the
    /// `get*id` family reports and the `set*id` family mutates. Never
    /// passed to the host.
    pub creds: Mutex<Creds>,
}

impl Process {
    /// Build the process state for a freshly loaded image. `creds` is the
    /// container's initial virtual identity (Stage 17: root by default,
    /// `--user` otherwise).
    pub fn from_plan(plan: &LoadPlan, files: FdTable, exe: String, argv: Vec<String>, creds: Creds) -> Arc<Self> {
        Arc::new(Self {
            mem: Mutex::new(ToyMemory::from_plan(plan)),
            files: Mutex::new(files),
            signals: Mutex::new(SignalState::default()),
            exe: Mutex::new(exe),
            argv: Mutex::new(argv),
            umask: Mutex::new(0o022),
            rlimits: Mutex::new(std::collections::BTreeMap::new()),
            shared_refs: Mutex::new(Vec::new()),
            exec_steps: AtomicI64::new(0),
            creds: Mutex::new(creds),
        })
    }

    /// A bare-bones process for a task whose fork snapshot is missing (a
    /// "cannot happen" fallback: every sandbox task descends from the init
    /// task, which is registered at spawn). The arenas use the standard
    /// constants so memory syscalls behave sanely.
    pub fn fallback() -> Arc<Self> {
        use crate::loader::{BRK_ARENA_LEN, DYN_LOAD_BASE, MMAP_ARENA_BASE, MMAP_ARENA_LEN};
        use crate::mem::{BrkTracker, Range};
        let mem = ToyMemory {
            brk: BrkTracker::new(DYN_LOAD_BASE, BRK_ARENA_LEN),
            mmap_arena: crate::mem::Arena::new(Range {
                start: MMAP_ARENA_BASE,
                len: MMAP_ARENA_LEN,
            }),
        };
        Arc::new(Self {
            mem: Mutex::new(mem),
            files: Mutex::new(FdTable::new(&[])),
            signals: Mutex::new(SignalState::default()),
            exe: Mutex::new(String::new()),
            argv: Mutex::new(Vec::new()),
            umask: Mutex::new(0o022),
            rlimits: Mutex::new(std::collections::BTreeMap::new()),
            shared_refs: Mutex::new(Vec::new()),
            exec_steps: AtomicI64::new(0),
            creds: Mutex::new(Creds::root(0, 0)),
        })
    }

    /// Snapshot the process for a `clone(flags)`: fields whose `CLONE_*`
    /// flag is set are shared (the `Arc<Mutex<_>>` in the Task/Process indirection
    /// makes per-field sharing a non-goal — see the note below), the rest are
    /// deep-copied.
    ///
    /// Per-field sharing granularity: because `Process` owns its fields
    /// directly, `CLONE_VM`-without-`CLONE_FILES` etc. share at *process*
    /// granularity, not field granularity. This is a documented Stage 4
    /// simplification: the milestone's fork shares nothing and pthread-style
    /// clone shares everything (`CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|
    /// CLONE_THREAD`), and the in-between cases (vfork's `CLONE_VM` alone)
    /// work correctly only for the shared-memory part — which is the only
    /// part vfork's child touches before exec. See the stage document.
    pub fn snapshot_for_clone(self: &Arc<Self>, flags: i32) -> Arc<Process> {
        let share_all = flags & CLONE_VM != 0; // pthread-style or vfork: share everything
        if share_all {
            return Arc::clone(self);
        }
        // Plain fork copies slots, not open descriptions: duplicated Gofer
        // fids keep one lifetime and one offset, as with Linux fork.
        Arc::new(Process {
            mem: Mutex::new(self.mem.lock().unwrap().clone()),
            files: Mutex::new(self.files.lock().unwrap().clone_for_fork()),
            signals: Mutex::new(self.signals.lock().unwrap().clone_for_fork()),
            exe: Mutex::new(self.exe.lock().unwrap().clone()),
            argv: Mutex::new(self.argv.lock().unwrap().clone()),
            umask: Mutex::new(*self.umask.lock().unwrap()),
            rlimits: Mutex::new(self.rlimits.lock().unwrap().clone()),
            shared_refs: Mutex::new(self.shared_refs.lock().unwrap().clone()),
            exec_steps: AtomicI64::new(0),
            creds: Mutex::new(self.creds.lock().unwrap().clone()),
        })
    }
}

/// `CLONE_VM` (`sched.h`): share the address space.
pub const CLONE_VM: i32 = 0x100;
/// `CLONE_FS`: share fs info (cwd). Folded into process granularity (documented).
pub const CLONE_FS: i32 = 0x200;
/// `CLONE_FILES` (`sched.h`): share the fd table.
pub const CLONE_FILES: i32 = 0x400;
/// `CLONE_SIGHAND` (`sched.h`): share signal handlers.
pub const CLONE_SIGHAND: i32 = 0x800;
/// `CLONE_THREAD` (`sched.h`): same thread group (requires VM|FS|FILES|SIGHAND).
pub const CLONE_THREAD: i32 = 0x10000;
/// `CLONE_VFORK` (`sched.h`): parent sleeps until child execs/exits.
pub const CLONE_VFORK: i32 = 0x4000;
/// Namespace-creation flags Avisor refuses (`EPERM`): namespaces are
/// beyond a learning sandbox (gVisor virtualizes them; we do not).
pub const CLONE_NEWNS: i32 = 0x20000;
pub const CLONE_NEWCGROUP: i32 = 0x2000000;
pub const CLONE_NEWUTS: i32 = 0x4000000;
pub const CLONE_NEWIPC: i32 = 0x8000000;
pub const CLONE_NEWUSER: i32 = 0x10000000;
pub const CLONE_NEWPID: i32 = 0x20000000;
pub const CLONE_NEWNET: i32 = 0x40000000;

/// One schedulable sandbox thread.
pub struct Task {
    /// Real kernel tid — the pid the notification carries; also used for
    /// `process_vm_*` access (the Sentry is an ancestor of every sandbox
    /// task, so the descendant check passes for the whole tree).
    pub real_tid: libc::pid_t,
    /// Real thread-group id (what `getpid()` CONTINUEs return).
    pub real_tgid: libc::pid_t,
    /// The process this task belongs to.
    pub proc_: Arc<Process>,
    /// `PR_SET_NAME` storage (the task's comm, 16 bytes NUL-padded).
    pub comm: std::sync::Mutex<[u8; 16]>,
    /// Whether `PR_SET_KEEPCAPS` is enabled for this thread.
    ///
    /// Linux stores this credential attribute per thread, inherits it across
    /// `clone(2)`/`fork(2)`, and clears it during `execve(2)`. Avisor does not
    /// currently grant capabilities, but preserving the flag's observable
    /// `prctl(2)` semantics lets capability-aware programs follow their
    /// normal privilege-dropping startup path.
    pub keepcaps: AtomicBool,
}

impl Task {
    /// The pid to use for `process_vm_*` calls from this task's handlers.
    pub fn mem_pid(&self) -> libc::pid_t {
        self.real_tid
    }
}

/// The initial comm: the program's basename is unknown here, so use the
/// sandbox label (execve could refine it later; PR_GET_NAME just needs
/// something sane).
pub fn default_comm() -> [u8; 16] {
    let mut c = [0u8; 16];
    // len()-driven so a rename of the label can never desync the copy length.
    let label = b"avisor";
    c[..label.len()].copy_from_slice(label);
    c
}

/// The pid↔task registry plus the fork-snapshot queue.
#[derive(Default)]
pub struct TaskTable {
    /// Live tasks by real tid.
    tasks: BTreeMap<i32, Arc<Task>>,
    /// `(parent_tid, snapshot)` taken at clone time, claimed FIFO by the
    /// child's first notification.
    pending: VecDeque<(i32, Arc<Process>, bool)>,
}

impl TaskTable {
    /// Register the init task at spawn.
    pub fn register_init(&mut self, task: Arc<Task>) {
        self.tasks.insert(task.real_tid, task);
    }

    /// Queue a fork snapshot taken when a clone was CONTINUE'd.
    pub fn queue_fork_child(&mut self, parent_tid: i32, snapshot: Arc<Process>, keepcaps: bool) {
        self.pending.push_back((parent_tid, snapshot, keepcaps));
    }

    /// Look up the task for a notification source tid, instantiating it from
    /// a fork snapshot (or the fallback process) on first sight.
    pub fn get_or_instantiate(&mut self, tid: i32) -> Arc<Task> {
        if let Some(t) = self.tasks.get(&tid) {
            return Arc::clone(t);
        }
        let ppid = parent_of(tid).unwrap_or(1);
        let tgid = tgid_of(tid).unwrap_or(tid);
        let (proc_, keepcaps, creator) = match self.claim_snapshot(ppid, tgid) {
            Some((proc_, keepcaps, parent)) => (proc_, keepcaps, Some(parent)),
            None => {
                crate::trace!("task {tid}: no fork snapshot from ppid {ppid}; fallback process");
                (Process::fallback(), false, None)
            }
        };
        // Stage 17 per-thread signal state: a recycled tid starts clean,
        // and a new task inherits its creator's blocked set (Linux: the
        // mask is copied at clone/fork time; we copy at first sight of the
        // child, which is equivalent for well-behaved creators).
        {
            let mut signals = proc_.signals.lock().unwrap();
            signals.drop_thread(tid);
            if let Some(parent) = creator {
                let inherited = signals.mask_of(parent);
                signals.set_mask(tid, inherited);
            }
        }
        let task = Arc::new(Task {
            real_tid: tid,
            real_tgid: tgid,
            proc_,
            comm: std::sync::Mutex::new(default_comm()),
            keepcaps: AtomicBool::new(keepcaps),
        });
        self.tasks.insert(tid, Arc::clone(&task));
        crate::trace!("task {tid} instantiated (tgid {tgid}, {} pending snapshots left)", self.pending.len());
        task
    }

    /// Claim the snapshot queued for a new task, returning it together with
    /// the creating task's tid (for signal-mask inheritance). Two shapes:
    ///
    /// - **fork/vfork**: `/proc/<tid>/stat`'s ppid IS the forking task's tid
    ///   — an exact match.
    /// - **CLONE_THREAD**: `/proc` reports the thread GROUP's parent (the
    ///   group leader's ppid), never the creating thread's tid, so an exact
    ///   match can never succeed. Match instead a pending snapshot whose
    ///   creator shares the child's thread group. Two threads created
    ///   concurrently by the same group may claim each other's snapshot —
    ///   harmless, because CLONE_THREAD snapshots are `Arc::clone`s of the
    ///   same shared Process.
    fn claim_snapshot(&mut self, ppid: i32, child_tgid: i32) -> Option<(Arc<Process>, bool, i32)> {
        if let Some(index) = self.pending.iter().position(|(parent, _, _)| *parent == ppid) {
            return self.pending.remove(index).map(|(parent, snapshot, keepcaps)| (snapshot, keepcaps, parent));
        }
        let index = self.pending.iter().position(|(parent, _, _)| {
            self.tasks.get(parent).is_some_and(|p| p.real_tgid == child_tgid)
        })?;
        self.pending.remove(index).map(|(parent, snapshot, keepcaps)| (snapshot, keepcaps, parent))
    }

    /// Fetch an existing task.
    pub fn get(&self, tid: i32) -> Option<Arc<Task>> {
        self.tasks.get(&tid).map(Arc::clone)
    }

    /// All known tids (for process-group/broadcast kills).
    pub fn tids(&self) -> Vec<i32> {
        self.tasks.keys().copied().collect()
    }

    /// Remove a task (thread exit or eager `exit_group` cleanup), dropping
    /// its per-thread signal state.
    pub fn remove(&mut self, tid: i32) {
        if let Some(t) = self.tasks.remove(&tid) {
            t.proc_.signals.lock().unwrap().drop_thread(tid);
        }
    }

    /// Remove every task of the given thread group (`exit_group`).
    pub fn remove_tgid(&mut self, tgid: i32) {
        let removed: Vec<i32> = self
            .tasks
            .iter()
            .filter(|(_, t)| t.real_tgid == tgid)
            .map(|(tid, _)| *tid)
            .collect();
        for tid in removed {
            self.remove(tid);
        }
    }

    /// Whether any sandbox task is still known — the run loop's termination
    /// condition together with the reaper's findings.
    pub fn is_empty(&self) -> bool {
        self.tasks.is_empty() && self.pending.is_empty()
    }
}

/// The virtual signal state of one process (see `crate::signal` for the
/// delivery machinery; this is the data those handlers manipulate).
#[derive(Clone)]
pub struct SignalState {
    /// Dispositions per signal, indexed `signo - 1`.
    pub actions: Vec<SigAction>,
    /// Blocked sets, per thread (Stage 17: Linux keeps masks per-thread —
    /// glibc's setxid rendezvous blocks everything in the CALLING thread
    /// only, and a process-wide mask swallowed the broadcast). A tid with
    /// no entry has an empty mask.
    pub masks: BTreeMap<i32, SigSet>,
    /// Signals sent to the process that no handler has consumed yet
    /// (process-directed: `kill(2)` and friends).
    pub pending: SigSet,
    /// Pending signals targeted at specific threads, by tid
    /// (`tkill`/`tgkill`) — per-thread because a broadcast to N threads
    /// must deliver N times; a shared bit would coalesce (Stage 17).
    pub pending_thread: BTreeMap<i32, SigSet>,
    /// `sigaltstack`: `(sp, size)` when an alternate stack is installed.
    pub altstack: Option<(u64, u64, i32)>,
    /// `rt_sigsuspend` semantics: `(tid, mask)` to restore once the waking
    /// signal has been delivered (Linux restores the old mask only *after*
    /// the handler runs; `deliver_on_answer` applies this at delivery time).
    pub suspend_restore: Option<(i32, SigSet)>,
    /// Absolute sandbox-uptime deadline for `ITIMER_REAL`, in nanoseconds.
    ///
    /// Linux interval timers are process-scoped and survive `execve(2)`.
    /// `None` means the timer is disarmed.
    pub real_timer_deadline_ns: Option<i128>,
    /// Reload period for `ITIMER_REAL`, in nanoseconds. Zero makes the
    /// current arm one-shot, as specified by `setitimer(2)`.
    pub real_timer_interval_ns: i128,
}

impl Default for SignalState {
    fn default() -> Self {
        Self {
            actions: vec![SigAction::default(); NSIG],
            masks: BTreeMap::new(),
            pending: 0,
            pending_thread: BTreeMap::new(),
            altstack: None,
            suspend_restore: None,
            real_timer_deadline_ns: None,
            real_timer_interval_ns: 0,
        }
    }
}

impl SignalState {
    /// Disposition of `signo` (`SIG_DFL`/`SIG_IGN`/handler address).
    pub fn handler_of(&self, signo: i32) -> u64 {
        if !(1..NSIG as i32).contains(&signo) {
            return avisor_abi::signal::SIG_DFL;
        }
        self.actions[signo as usize - 1].handler
    }

    /// The blocked set of thread `tid` (empty when it never set one).
    pub fn mask_of(&self, tid: i32) -> SigSet {
        self.masks.get(&tid).copied().unwrap_or(0)
    }

    /// Install `tid`'s blocked set (an empty set drops the entry).
    pub fn set_mask(&mut self, tid: i32, mask: SigSet) {
        if mask == 0 {
            self.masks.remove(&tid);
        } else {
            self.masks.insert(tid, mask);
        }
    }

    /// Every signal pending for `tid`: process-directed plus its own
    /// thread-directed set.
    pub fn pending_for(&self, tid: i32) -> SigSet {
        self.pending | self.pending_thread.get(&tid).copied().unwrap_or(0)
    }

    /// Consume one delivered signal for `tid`: the thread-directed set has
    /// priority (a directed send is for this thread specifically).
    pub fn clear_pending(&mut self, tid: i32, signo: i32) {
        if let Some(set) = self.pending_thread.get_mut(&tid)
            && sigismember(*set, signo)
        {
            *set = sigdelset(*set, signo);
            if *set == 0 {
                self.pending_thread.remove(&tid);
            }
            return;
        }
        self.pending = sigdelset(self.pending, signo);
    }

    /// Record a pending signal: thread-directed for tkill/tgkill, shared
    /// otherwise.
    pub fn add_pending(&mut self, tid: i32, signo: i32, directed: bool) {
        if directed {
            let set = self.pending_thread.entry(tid).or_insert(0);
            *set = sigaddset(*set, signo);
        } else {
            self.pending = sigaddset(self.pending, signo);
        }
    }

    /// Drop per-thread state when a task dies (or before a recycled tid is
    /// reused): its mask and any thread-directed pending signals.
    pub fn drop_thread(&mut self, tid: i32) {
        self.masks.remove(&tid);
        self.pending_thread.remove(&tid);
    }

    /// Fork semantics: pending signals are not inherited; dispositions and
    /// the mask map are (the forking thread's entry is what matters — the
    /// child task inherits it by tid at instantiation).
    fn clone_for_fork(&self) -> Self {
        Self {
            actions: self.actions.clone(),
            masks: self.masks.clone(),
            pending: 0,
            pending_thread: BTreeMap::new(),
            altstack: self.altstack,
            suspend_restore: None,
            // POSIX interval timers are not inherited across fork.
            real_timer_deadline_ns: None,
            real_timer_interval_ns: 0,
        }
    }
}

/// Read a task's ppid from `/proc/<tid>/stat` (field 4, after the
/// parenthesized comm — which itself can contain spaces/parens, so we split
/// at the LAST ')').
fn parent_of(tid: i32) -> Option<i32> {
    let stat = std::fs::read_to_string(format!("/proc/{tid}/stat")).ok()?;
    let tail = stat.rsplit(')').next()?;
    let mut fields = tail.split_whitespace();
    let _state = fields.next()?;
    fields.next()?.parse().ok()
}

/// Read a task's tgid from `/proc/<tid>/status` ("Tgid:" line).
fn tgid_of(tid: i32) -> Option<i32> {
    let status = std::fs::read_to_string(format!("/proc/{tid}/status")).ok()?;
    for line in status.lines() {
        if let Some(v) = line.strip_prefix("Tgid:") {
            return v.trim().parse().ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signal_state_indexing() {
        let mut s = SignalState::default();
        s.actions[0].handler = 99; // SIGHUP
        assert_eq!(s.handler_of(avisor_abi::signal::SIGHUP), 99);
        assert_eq!(s.handler_of(avisor_abi::signal::SIGTERM), 0); // SIG_DFL
        assert_eq!(s.handler_of(0), 0);
        assert_eq!(s.handler_of(9999), 0);
    }

    #[test]
    fn fork_snapshot_fifo() {
        let mut table = TaskTable::default();
        let first = Process::fallback();
        let second = Process::fallback();
        table.queue_fork_child(100, Arc::clone(&first), true);
        table.queue_fork_child(100, Arc::clone(&second), false);
        assert!(table.claim_snapshot(101, 101).is_none());
        let first_snapshot = table.claim_snapshot(100, 100).unwrap();
        assert!(Arc::ptr_eq(&first_snapshot.0, &first));
        assert!(first_snapshot.1);
        let second_snapshot = table.claim_snapshot(100, 100).unwrap();
        assert!(Arc::ptr_eq(&second_snapshot.0, &second));
        assert!(!second_snapshot.1);
        assert!(table.is_empty());
    }

    #[test]
    fn parent_of_self() {
        // The test process can read its own children's ppid only when a
        // child exists; assert the parse on our own /proc entry instead:
        // ppid of this test process is our parent (cargo test runner).
        let me = std::process::id() as i32;
        let ppid = parent_of(me);
        assert!(ppid.is_some() && ppid.unwrap() > 1, "parsed ppid: {ppid:?}");
    }
}
