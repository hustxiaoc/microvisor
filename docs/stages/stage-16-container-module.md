# Stage 16 — The Systematic Container Module

> Implementation: [commit `c4aeefa`](https://github.com/provon/avisor/commit/c4aeefa)

Stage 16 turns Avisor's scattered container fragments into one declarative,
systematically applied environment, modeled on the setup discipline of
**kiri-init** (a production container agent in Rust — one supervisor, one
`clone3`, no runc/shim — studied from a local checkout at
`~/learning/kiri/crates/kiri-init`) and enforced by the Sentry's virtual
kernel the way gVisor enforces its container environment.

## Concepts Learned

### What "a container" is made of

A container runtime builds an environment out of the same ingredients every
time: a root filesystem, a UTS identity (hostname/domainname), a managed set
of `/etc` files, extra mounts (tmpfs scratch space), masked paths
(runc's `MaskedPaths`), a read-only-root policy, an environment block, and a
working directory. kiri-init materializes all of this into one `Prepared`
struct **before** any process exists, then a single `clone3` creates the
container's PID 1 and applies the plan in a fixed order: mount filesystems,
bind the `/etc` files, apply masks and read-only remounts, set the hostname,
exec.

### Why Avisor virtualizes the container instead of namespacing it

kiri-init creates **real** kernel namespaces because its containers run real
syscalls against the host kernel. Avisor's sandbox never does: `uname`,
`mount`, `gethostname`, `/proc`, `/sys` are all *emulated by the Sentry*.
Wrapping the sandbox in real UTS/MNT namespaces would virtualize state the
guest cannot observe — dead weight. The only namespaces that would change
observable behavior are PID and USER, and those are a process-model overhaul
(the task table, `waitpid`, `kill`, and stat translation are keyed on real
ids) — documented as future work.

So Stage 16 adopts kiri-init's *discipline*, not its syscalls:

| kiri-init (real kernel) | Avisor Stage 16 (virtual kernel) |
| --- | --- |
| `RunSpec` decoded from the wire | `ContainerSpec` — owned plain data, daemon-ready |
| `prepare()`: materialize before clone | `container::prepare()`: validate + build the mount plan pre-fork |
| bind-mounted `/etc/{hostname,hosts,resolv.conf}` | `MountKind::BindFile` — in-memory read-only file mounts |
| `MaskedPaths` (/dev/null binds, ro empty dirs) | `MountKind::NullMask` / read-only empty tmpfs |
| `--read-only` root remount (`MS_REMOUNT\|MS_BIND\|MS_RDONLY`) | per-mount `readonly` flag → `EROFS` in every mutating handler **plus** the Gofer's own ro enforcement |
| `sethostname(2)` in the new UTS ns | virtualized `sethostname`/`setdomainname` updating `Kernel.identity` |
| child `close_range(3, …)` fd hygiene | same, in `child_main` |
| start refusal ≠ exit 127 | the handoff spin watches for child death and fails the start |

### One identity, three views

A native UTS namespace gives `uname(2)`, `gethostname(3)`, and
`/proc/sys/kernel/hostname` one shared source of truth. Avisor previously
had the nodename hard-coded in **two inconsistent places** (`"sandbox"` in
`uname`, `"avisor"` in sysfs). Stage 16 introduces `Kernel.identity` —
hostname + domainname, initialized from the spec, mutated by the new
`sethostname`/`setdomainname` handlers — and points `uname`,
`/proc/sys/kernel/*`, and `/sys/kernel/*` at it.

## What Was Built

- **`crates/avisor-sentry/src/container/container.rs`** — `ContainerSpec` (owned plain
  data: rootfs, identity, env, workdir, read-only, tmpfs/mask lists, program,
  argv, net), `MountPlan`, `Prepared`, and `prepare()`. Everything that does
  not need the rootfs is validated and materialized here: hostname charset,
  env `K=V` shape, absolute container paths, the default `PATH` for
  `--env-clear`, and the injected `/etc` file contents (`hosts` carries
  loopback + the container name; `resolv.conf` copies the host's, read at
  prepare time from a fixed path — supervisor introspection, not guest I/O).
- **VFS (`vfs.rs`)** — `Mount.readonly`; new kinds `BindFile(Arc<Vec<u8>>)`
  and `NullMask`; `Vfs::from_plan` builds the default table plus the plan;
  `readonly_at` and `entries` (the `/proc/mounts` snapshot). The longest-
  prefix `locate` needed no changes — a file-granularity mount point just
  works.
- **Handlers** — `Kernel.identity`; `special_file_of` / `ensure_writable`
  helpers; `openat` serves bind files as read-only `MemFile`s and masks as
  the null device, and rejects write intent on read-only mounts before any
  backing store is touched; `newfstatat`, `readlinkat`, `faccessat` answer
  for the special files; `mkdirat`/`unlinkat` and the whole fsops mutating
  family (`chmod`/`chown`/`truncate`/`rename`/`symlink`/`link`) return
  `EROFS` on read-only mounts. New syscalls: `sethostname(170)`,
  `setdomainname(171)`.
- **procfs** — `/proc/sys/kernel/{hostname,domainname,ostype,osrelease,
  version}` (enumerable), `/proc/mounts` generated from the real mount
  table, `/sys/kernel/hostname` from the live identity.
- **Supervisor** — `spawn()` consumes only a `Prepared` (the contract a
  future daemon reuses); the workdir is validated/created through the Gofer
  (`mkdir -p` semantics; on a read-only root a missing workdir fails the
  start); mask targets are classified file-vs-dir once the Gofer can stat
  them; the sandbox child does `close_range(3, …)` instead of enumerating
  fds; the fd-handoff spin fails fast when the child dies during setup.
- **Gofer** — `serve(fd, root, read_only)`: the 9P layer refuses every
  mutating request with `EROFS`; Landlock grants only read-class rights
  beneath the root; the namespace pivot remounts the root `MS_RDONLY` after
  `pivot_root`. Three independent enforcement layers behind the Sentry's
  own checks.
- **CLI** — `--hostname`, `--domainname`, `--env K=V`, `--env-clear`,
  `--workdir`, `--read-only`, `--tmpfs PATH`, `--mask PATH` (all repeatable
  where sensible); env defaults to inherit, `--env-clear` seeds a default
  `PATH` like Docker.

## End-to-End Flow

```text
avisor run --hostname agentbox --read-only --tmpfs /tmp /bin/sh
  │
  ├─ CLI: parse flags → ContainerSpec
  ├─ container::prepare(spec) → Prepared          (no process exists yet)
  │    identity, envp, mount plan (tmpfs + /etc BindFiles + masks)
  └─ supervisor::spawn(prepared)
       ├─ fork Gofer(read_only)  → EROFS guard + ro Landlock/pivot
       ├─ ensure_workdir via 9P  (mkdir -p, or fail on ro root)
       ├─ classify masks         (dir → ro tmpfs, file → NullMask)
       ├─ read ELF through the Gofer, plan the load
       ├─ fork sandbox child → close_range → load → trap-all filter
       └─ Kernel::new(.., &prepared)
            Vfs::from_plan(mounts, read_only)  +  identity
       guest: uname/sethostname ↔ Kernel.identity ↔ /proc//sys views
              every mutating fs op → ensure_writable → EROFS on ro mounts
```

## Run and Verify

```bash
cargo build
./target/debug/avisor run --root /tmp/bbroot \
    --hostname agentbox --domainname example.test --workdir /work \
    --read-only --tmpfs /tmp --env GREETING=hi \
    /bin/busybox sh -c 'hostname; cat /etc/hostname; pwd; \
        echo x > /x; echo x > /tmp/ok && echo tmp-ok; cat /proc/mounts'

# expected: agentbox / agentbox / /work /
#   "sh: can't create /x: Read-only file system" / tmp-ok /
#   a /proc/mounts listing the ro root, the rw /tmp tmpfs, and the binds
```

Integration tests (`cargo test --test syscalls stage16`): identity round
trip (`stage16_container_identity`), read-only + tmpfs + masks
(`stage16_read_only_tmpfs_and_masks`), `/proc/mounts`
(`stage16_proc_mounts_lists_the_virtual_table`), workdir creation and the
read-only start failure (`stage16_workdir_creation_and_read_only_failure`).

## Known Limitations and Divergences

- **No real PID/USER namespaces.** Stage 17 virtualizes credentials and Stage
  19 virtualizes process IDs in the Sentry rather than wrapping tasks in host
  namespaces.
- **EROFS precedes existence checks.** On a read-only mount we return
  `EROFS` even where native Linux would first report `ENOENT` (e.g.
  `unlink` of a nonexistent file) — the check runs before the backing store
  is consulted, by design.
- **Injected `/etc` files are read-only in-memory copies.** Writes return
  `EROFS` (Docker's are writable binds); `sethostname` does not rewrite
  `/etc/hostname` (matching native).
- **A masked directory can be `umount`ed by the guest** (it is a tmpfs
  mount, and the guest may mount tmpfs). Docker-with-`CAP_SYS_ADMIN`
  behaves the same; without a capability model we accept it.
- **fd-based metadata ops skip the ro check** (`fchmod`/`ftruncate` on an
  already-open fd of a ro mount): a writable fd cannot be obtained on a ro
  mount, so this only affects fds opened before a hypothetical remount —
  and remount is not virtualized.
- **`utimensat` remains ENOSYS** (pre-existing): busybox `touch` reports
  "Function not implemented" after creating the file, on any root.
- **`--env-clear` + no `--env`** gives the guest only the default `PATH`;
  there is no image config to inherit from (Avisor rootfs is a plain
  directory — no layers/overlayfs this stage).
