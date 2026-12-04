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
//! - A **Task** is one schedulable thread: a real host tid used only by the
//!   platform plus a Sentry-owned virtual tid/tgid visible to the guest.
//!   This mirrors gVisor's PID namespace
//!   ([`pkg/sentry/kernel/pid_namespace.go`](https://github.com/google/gvisor/blob/master/pkg/sentry/kernel/pid_namespace.go)):
//!   init is virtual PID 1, forked processes receive new tgids, and threads
//!   receive distinct tids in their process leader's tgid.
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
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

use avisor_abi::signal::{NSIG, SigAction, SigSet, sigaddset, sigdelset, sigismember};

use crate::fs::FdTable;
use crate::loader::LoadPlan;
use crate::mem::ToyMemory;

/// One process-owned POSIX timer created by `timer_create(2)`.
///
/// Linux keeps these timers outside the fd table and identifies them with a
/// process-local integer. Avisor stores deadlines in the timer's selected
/// virtual clock domain so absolute `CLOCK_REALTIME` and rebased
/// `CLOCK_MONOTONIC` arms retain their distinct semantics.
#[derive(Clone, Debug)]
pub struct PosixTimer {
    /// `CLOCK_REALTIME` or `CLOCK_MONOTONIC`.
    pub clock_id: i32,
    /// Signal delivered at expiry, or `None` for `SIGEV_NONE`.
    pub signal: Option<i32>,
    /// Virtual tid selected by Linux's `SIGEV_THREAD_ID` extension.
    ///
    /// The guest sees virtual tids, so expiry resolves this back to a tracked
    /// task before adding a thread-directed pending signal.
    pub target_virtual_tid: Option<i32>,
    /// Opaque `sigev_value` copied into `siginfo_t.si_value` at expiry.
    ///
    /// glibc uses this pointer to find its userspace `SIGEV_THREAD`
    /// descriptor after the helper thread returns from `rt_sigtimedwait`.
    pub signal_value: u64,
    /// Absolute deadline in `clock_id` nanoseconds; `None` means disarmed.
    pub deadline_ns: Option<i128>,
    /// Periodic reload interval in nanoseconds; zero means one-shot.
    pub interval_ns: i128,
    /// Expirations beyond the first notification that have coalesced.
    pub overrun: i32,
}

/// One Sentry-owned controlling terminal association.
///
/// Linux stores a terminal's foreground process group and session in kernel
/// tty state. A managed exec's real PTY belongs to the exec child session,
/// while the detached Sentry is outside that session and cannot issue
/// `tcgetpgrp(3)` or `tcsetpgrp(3)` on the slave. Avisor therefore keeps the
/// guest-visible IDs here and uses the retained host fd only for byte,
/// termios, and window-size operations.
pub struct ControllingTerminal {
    /// Retained duplicate of the managed process's PTY slave.
    pub host_fd: OwnedFd,
    /// Guest-visible foreground process-group ID.
    pub foreground_pgid: Mutex<i32>,
    /// Guest-visible session ID.
    pub session_id: i32,
}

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
    /// The virtual credentials (Stage 17, rootless container): what the
    /// `get*id` family reports and the `set*id` family mutates. Never
    /// passed to the host.
    pub creds: Mutex<Creds>,
    /// Host descriptor for this process's controlling terminal.
    ///
    /// Ordinary foreground `run` processes can open the supervisor's
    /// `/dev/tty` directly. A managed exec belongs to a PTY session that the
    /// detached Sentry does not join, so its private exec trap duplicates the
    /// child's PTY slave here. Guest `/dev/tty` opens duplicate this retained
    /// descriptor, mirroring Linux's process/session association without
    /// making the Sentry itself acquire a controlling terminal.
    pub controlling_tty: Mutex<Option<Arc<ControllingTerminal>>>,
}

impl Process {
    /// Build the process state for a freshly loaded image. `creds` is the
    /// container's initial virtual identity (Stage 17: root by default,
    /// `--user` otherwise).
    pub fn from_plan(
        plan: &LoadPlan,
        files: FdTable,
        exe: String,
        argv: Vec<String>,
        creds: Creds,
    ) -> Arc<Self> {
        Arc::new(Self {
            mem: Mutex::new(ToyMemory::from_plan(plan)),
            files: Mutex::new(files),
            signals: Mutex::new(SignalState::default()),
            exe: Mutex::new(exe),
            argv: Mutex::new(argv),
            umask: Mutex::new(0o022),
            rlimits: Mutex::new(std::collections::BTreeMap::new()),
            shared_refs: Mutex::new(Vec::new()),
            creds: Mutex::new(creds),
            controlling_tty: Mutex::new(None),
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
            creds: Mutex::new(Creds::root(0, 0)),
            controlling_tty: Mutex::new(None),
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
            creds: Mutex::new(self.creds.lock().unwrap().clone()),
            controlling_tty: Mutex::new(self.controlling_tty.lock().unwrap().clone()),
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
    /// Real thread-group id used only for host lifecycle operations.
    pub real_tgid: libc::pid_t,
    /// Guest-visible thread ID allocated by the Sentry PID namespace.
    pub virtual_tid: i32,
    /// Guest-visible thread-group ID (`getpid(2)`).
    pub virtual_tgid: i32,
    /// Guest-visible parent process ID (`getppid(2)`), or zero for init.
    pub virtual_parent_tgid: i32,
    /// The process this task belongs to.
    pub proc_: Arc<Process>,
    /// Number of trusted trampoline syscalls still expected from this task.
    ///
    /// While greater than zero, this exact thread's `mmap(2)`,
    /// `mprotect(2)`, and `munmap(2)` calls execute in the host kernel. The
    /// counter must be task-local rather than process-wide: sibling Linux
    /// threads share an address space and may issue ordinary `mmap(2)` calls
    /// concurrently, but only the thread receiving the reserved trampoline
    /// signal is authorized to materialize the staged mapping.
    pub trampoline_steps: AtomicI64,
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
    /// Whether this task is trusted runtime machinery rather than a
    /// guest-visible process.
    ///
    /// Managed containers retain one filtered launcher process. It is
    /// assigned virtual PID zero and may use only the private lifecycle
    /// protocol; fork children become ordinary guest tasks when the Sentry
    /// installs their requested image.
    pub internal: AtomicBool,
}

impl Task {
    /// The pid to use for `process_vm_*` calls from this task's handlers.
    pub fn mem_pid(&self) -> libc::pid_t {
        self.real_tid
    }

    /// Return whether this task may be addressed through guest PID surfaces.
    ///
    /// Managed containers retain a launcher with virtual PID zero. It is
    /// Sentry implementation machinery rather than a Linux task in the
    /// guest namespace, so procfs, positive-PID lookup, and other
    /// guest-facing enumerations must exclude it.
    pub fn is_guest_visible(&self) -> bool {
        self.virtual_tid > 0
            && self.virtual_tgid > 0
            && !self.internal.load(Ordering::Acquire)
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
pub struct TaskTable {
    /// Live tasks by real tid.
    tasks: BTreeMap<i32, Arc<Task>>,
    /// Guest-visible tid to real-tid mapping. The reverse direction is the
    /// `tasks` map itself, so both lookups remain explicit and auditable.
    virtual_to_real: BTreeMap<i32, i32>,
    /// Historical real process leader to virtual tgid mapping. Entries
    /// survive task removal so `wait4(2)` can translate the PID after the
    /// child has become a zombie and disappeared from the live task table.
    real_to_virtual_process: BTreeMap<i32, i32>,
    /// Historical virtual tgid to real process leader mapping. Clone exit
    /// binds this before the child runs, and the entry survives live-task
    /// removal so a parent can still select an already-exited child in
    /// `wait4(2)` or `waitid(2)`.
    virtual_to_real_process: BTreeMap<i32, i32>,
    /// Next never-before-used virtual task ID. IDs start at 1; reuse is
    /// intentionally deferred because PID wraparound is irrelevant at the
    /// learning sandbox's scale and monotonic IDs simplify diagnostics.
    next_virtual_id: i32,
    /// Clone snapshots reserved before the host clone executes. Reserving
    /// the virtual ID at syscall entry gives the lifecycle return translator
    /// the exact value that the parent must observe at syscall exit.
    pending: VecDeque<PendingTask>,
}

/// State reserved for one kernel-created child before its first trapped call.
struct PendingTask {
    parent_real_tid: i32,
    process: Arc<Process>,
    keepcaps: bool,
    virtual_tid: i32,
    virtual_tgid: i32,
    virtual_parent_tgid: i32,
}

impl Default for TaskTable {
    fn default() -> Self {
        Self {
            tasks: BTreeMap::new(),
            virtual_to_real: BTreeMap::new(),
            real_to_virtual_process: BTreeMap::new(),
            virtual_to_real_process: BTreeMap::new(),
            next_virtual_id: 1,
            pending: VecDeque::new(),
        }
    }
}

impl TaskTable {
    /// Register the init task at spawn.
    pub fn register_init(&mut self, task: Arc<Task>) {
        self.next_virtual_id = self.next_virtual_id.max(task.virtual_tid.saturating_add(1));
        if task.virtual_tid > 0 {
            self.virtual_to_real.insert(task.virtual_tid, task.real_tid);
            self.real_to_virtual_process
                .insert(task.real_tgid, task.virtual_tgid);
            self.virtual_to_real_process
                .insert(task.virtual_tgid, task.real_tgid);
        }
        self.tasks.insert(task.real_tid, task);
    }

    /// Reserve an identity and queue a clone snapshot.
    ///
    /// Returns the guest-visible child tid (also the tgid for a new process).
    pub fn queue_fork_child(
        &mut self,
        parent: &Task,
        snapshot: Arc<Process>,
        keepcaps: bool,
        thread: bool,
    ) -> i32 {
        let virtual_tid = self.allocate_virtual_id();
        let virtual_tgid = if thread {
            parent.virtual_tgid
        } else {
            virtual_tid
        };
        self.pending.push_back(PendingTask {
            parent_real_tid: parent.real_tid,
            process: snapshot,
            keepcaps,
            virtual_tid,
            virtual_tgid,
            virtual_parent_tgid: parent.virtual_tgid,
        });
        virtual_tid
    }

    /// Bind a successfully created host process to its reserved virtual PID.
    ///
    /// Clone threads do not call this because their virtual tid is not a
    /// process selector and their tgid already maps to the existing leader.
    pub fn bind_process_id(&mut self, virtual_tgid: i32, real_tgid: i32) {
        self.virtual_to_real_process.insert(virtual_tgid, real_tgid);
        self.real_to_virtual_process.insert(real_tgid, virtual_tgid);
    }

    /// Drop a reservation after the host clone syscall failed.
    pub fn cancel_fork_child(&mut self, virtual_tid: i32) {
        if let Some(index) = self
            .pending
            .iter()
            .position(|pending| pending.virtual_tid == virtual_tid)
        {
            self.pending.remove(index);
        }
    }

    /// Look up the task for a notification source tid, instantiating it from
    /// a fork snapshot (or the fallback process) on first sight.
    pub fn get_or_instantiate(&mut self, tid: i32) -> Arc<Task> {
        if let Some(t) = self.tasks.get(&tid) {
            return Arc::clone(t);
        }
        let ppid = parent_of(tid).unwrap_or(1);
        let tgid = tgid_of(tid).unwrap_or(tid);
        let pending = match self.claim_snapshot(ppid, tgid) {
            Some(pending) => pending,
            None => {
                crate::trace!("task {tid}: no fork snapshot from ppid {ppid}; fallback process");
                let virtual_tid = self.allocate_virtual_id();
                PendingTask {
                    parent_real_tid: ppid,
                    process: Process::fallback(),
                    keepcaps: false,
                    virtual_tid,
                    virtual_tgid: virtual_tid,
                    virtual_parent_tgid: 0,
                }
            }
        };
        // Stage 17 per-thread signal state: a recycled tid starts clean,
        // and a new task inherits its creator's blocked set (Linux: the
        // mask is copied at clone/fork time; we copy at first sight of the
        // child, which is equivalent for well-behaved creators).
        {
            let mut signals = pending.process.signals.lock().unwrap();
            signals.drop_thread(tid);
            let inherited = signals.mask_of(pending.parent_real_tid);
            signals.set_mask(tid, inherited);
        }
        let internal = self
            .tasks
            .get(&pending.parent_real_tid)
            .is_some_and(|parent| parent.internal.load(Ordering::Relaxed));
        let task = Arc::new(Task {
            real_tid: tid,
            real_tgid: tgid,
            virtual_tid: pending.virtual_tid,
            virtual_tgid: pending.virtual_tgid,
            virtual_parent_tgid: pending.virtual_parent_tgid,
            proc_: pending.process,
            trampoline_steps: AtomicI64::new(0),
            comm: std::sync::Mutex::new(default_comm()),
            keepcaps: AtomicBool::new(pending.keepcaps),
            internal: AtomicBool::new(internal),
        });
        self.virtual_to_real.insert(task.virtual_tid, tid);
        self.real_to_virtual_process
            .insert(task.real_tgid, task.virtual_tgid);
        self.virtual_to_real_process
            .insert(task.virtual_tgid, task.real_tgid);
        self.tasks.insert(tid, Arc::clone(&task));
        crate::trace!(
            "task real={tid}/{tgid} virtual={}/{} instantiated ({} pending snapshots left)",
            task.virtual_tid,
            task.virtual_tgid,
            self.pending.len()
        );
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
    fn claim_snapshot(&mut self, ppid: i32, child_tgid: i32) -> Option<PendingTask> {
        if let Some(index) = self
            .pending
            .iter()
            .position(|pending| pending.parent_real_tid == ppid)
        {
            return self.pending.remove(index);
        }
        let index = self.pending.iter().position(|pending| {
            self.tasks
                .get(&pending.parent_real_tid)
                .is_some_and(|parent| parent.real_tgid == child_tgid)
        })?;
        self.pending.remove(index)
    }

    /// Fetch an existing task.
    pub fn get(&self, tid: i32) -> Option<Arc<Task>> {
        self.tasks.get(&tid).map(Arc::clone)
    }

    /// Look up a task by guest-visible tid.
    pub fn get_virtual(&self, tid: i32) -> Option<Arc<Task>> {
        self.virtual_to_real
            .get(&tid)
            .and_then(|real| self.tasks.get(real))
            .map(Arc::clone)
    }

    /// Resolve a guest process ID to its thread-group leader.
    pub fn get_virtual_process(&self, tgid: i32) -> Option<Arc<Task>> {
        self.tasks
            .values()
            .find(|task| {
                task.is_guest_visible()
                    && task.virtual_tgid == tgid
                    && task.virtual_tid == tgid
            })
            .map(Arc::clone)
    }

    /// Translate a virtual process ID to its real thread-group leader.
    ///
    /// The historical mapping remains valid after task removal until the
    /// sandbox ends, which is required for waiting on an exited child.
    pub fn real_process_id(&self, virtual_tgid: i32) -> Option<i32> {
        self.virtual_to_real_process.get(&virtual_tgid).copied()
    }

    /// Translate a real process leader to its virtual PID, including exited
    /// children retained for wait-result translation.
    pub fn virtual_process_id(&self, real_tgid: i32) -> Option<i32> {
        self.real_to_virtual_process.get(&real_tgid).copied()
    }

    /// All known tasks, used by synthetic procfs and process-wide delivery.
    pub fn all_tasks(&self) -> Vec<Arc<Task>> {
        self.tasks.values().map(Arc::clone).collect()
    }

    /// All known tids (for process-group/broadcast kills).
    pub fn tids(&self) -> Vec<i32> {
        self.tasks.keys().copied().collect()
    }

    /// Remove a task (thread exit or eager `exit_group` cleanup), dropping
    /// its per-thread signal state.
    pub fn remove(&mut self, tid: i32) {
        if let Some(t) = self.tasks.remove(&tid) {
            self.virtual_to_real.remove(&t.virtual_tid);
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

    fn allocate_virtual_id(&mut self) -> i32 {
        let id = self.next_virtual_id;
        self.next_virtual_id = self
            .next_virtual_id
            .checked_add(1)
            .expect("virtual PID namespace exhausted");
        id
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
    /// Timer-origin `siginfo_t` records keyed by `(real_tid, signo)`.
    ///
    /// A real tid of zero denotes a process-directed signal. The signal set
    /// remains the source of truth for pending state; this side table carries
    /// the `SI_TIMER` payload needed by synchronous waiters.
    pub pending_timer_info: BTreeMap<(i32, i32), [u8; 128]>,
    /// `sigaltstack`: `(sp, size)` when an alternate stack is installed.
    pub altstack: Option<(u64, u64, i32)>,
    /// Deferred mask restores for waits that swapped in a temporary signal
    /// mask (`rt_sigsuspend`, and since Stage 24 the `ppoll`/`pselect6`/
    /// `epoll_pwait*` family), keyed by real tid: the mask to reinstall once
    /// the waking signal has been delivered. This is the *handshake* slot: a
    /// masked wait's `WaitMaskSwap::interrupt` records the pre-wait mask
    /// here, and `deliver_on_answer` moves it to `sigreturn_restore` when it
    /// actually stages a handler (proving the wait's `EINTR` carries a real
    /// delivery, not a raced signalfd read). Keyed per thread (Stage 24):
    /// one process-wide slot let two concurrently parked threads overwrite
    /// each other's restore.
    pub suspend_restore: BTreeMap<i32, SigSet>,
    /// Masks to reinstall when each thread's current signal handler returns,
    /// keyed by real tid, as a stack (nested handlers restore in LIFO
    /// order). This mirrors the kernel: a masked wait's `EINTR` pre-loads
    /// the handler frame's `uc_sigmask` with the pre-wait mask
    /// (`sigmask_to_save()` under `TIF_RESTORE_SIGMASK`), so the handler
    /// runs under the *temporary* mask and the original mask comes back
    /// only when `rt_sigreturn` executes. Avisor's `rt_sigreturn` is
    /// CONTINUEd (the host kernel owns the real frame), so the virtual half
    /// of that contract is applied by the dispatch hook in
    /// `signal::restore_mask_at_sigreturn`.
    pub sigreturn_restore: BTreeMap<i32, Vec<SigSet>>,
    /// Absolute sandbox-uptime deadline for `ITIMER_REAL`, in nanoseconds.
    ///
    /// Linux interval timers are process-scoped and survive `execve(2)`.
    /// `None` means the timer is disarmed.
    pub real_timer_deadline_ns: Option<i128>,
    /// Reload period for `ITIMER_REAL`, in nanoseconds. Zero makes the
    /// current arm one-shot, as specified by `setitimer(2)`.
    pub real_timer_interval_ns: i128,
    /// Process-local POSIX timer objects, indexed by the integer returned by
    /// `timer_create(2)`.
    pub posix_timers: BTreeMap<i32, PosixTimer>,
    /// Next candidate POSIX timer id. IDs are not reused until wraparound,
    /// keeping stale userspace handles from aliasing a newly created timer.
    pub next_posix_timer_id: i32,
}

impl Default for SignalState {
    fn default() -> Self {
        Self {
            actions: vec![SigAction::default(); NSIG],
            masks: BTreeMap::new(),
            pending: 0,
            pending_thread: BTreeMap::new(),
            pending_timer_info: BTreeMap::new(),
            altstack: None,
            suspend_restore: BTreeMap::new(),
            sigreturn_restore: BTreeMap::new(),
            real_timer_deadline_ns: None,
            real_timer_interval_ns: 0,
            posix_timers: BTreeMap::new(),
            next_posix_timer_id: 0,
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
            self.pending_timer_info.remove(&(tid, signo));
            if *set == 0 {
                self.pending_thread.remove(&tid);
            }
            return;
        }
        self.pending = sigdelset(self.pending, signo);
        self.pending_timer_info.remove(&(0, signo));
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
    /// reused): its mask, any thread-directed pending signals, and any
    /// deferred wait-mask restores.
    pub fn drop_thread(&mut self, tid: i32) {
        self.masks.remove(&tid);
        self.pending_thread.remove(&tid);
        self.pending_timer_info
            .retain(|(target_tid, _), _| *target_tid != tid);
        self.suspend_restore.remove(&tid);
        self.sigreturn_restore.remove(&tid);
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
            pending_timer_info: BTreeMap::new(),
            altstack: self.altstack,
            // A forked child is never mid-wait or mid-handler: no deferred
            // restores.
            suspend_restore: BTreeMap::new(),
            sigreturn_restore: BTreeMap::new(),
            // POSIX interval timers are not inherited across fork.
            real_timer_deadline_ns: None,
            real_timer_interval_ns: 0,
            // POSIX.1 timers are not inherited by the child of fork(2).
            posix_timers: BTreeMap::new(),
            next_posix_timer_id: 0,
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
        table.pending.push_back(PendingTask {
            parent_real_tid: 100,
            process: Arc::clone(&first),
            keepcaps: true,
            virtual_tid: 2,
            virtual_tgid: 2,
            virtual_parent_tgid: 1,
        });
        table.pending.push_back(PendingTask {
            parent_real_tid: 100,
            process: Arc::clone(&second),
            keepcaps: false,
            virtual_tid: 3,
            virtual_tgid: 3,
            virtual_parent_tgid: 1,
        });
        assert!(table.claim_snapshot(101, 101).is_none());
        let first_snapshot = table.claim_snapshot(100, 100).unwrap();
        assert!(Arc::ptr_eq(&first_snapshot.process, &first));
        assert!(first_snapshot.keepcaps);
        let second_snapshot = table.claim_snapshot(100, 100).unwrap();
        assert!(Arc::ptr_eq(&second_snapshot.process, &second));
        assert!(!second_snapshot.keepcaps);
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
