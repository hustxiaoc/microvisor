# Stage 17 — Rootless Container: Virtual Credentials

> Implementation: [commit `f80d968`](https://github.com/provon/avisor/commit/f80d968)

Stage 17 completes the container story from Stage 16: the guest now lives as
**root** — `id` says `uid=0(root)`, `whoami` says `root`, files it owns list
as `root:root` — while every host-side operation still runs with the
supervisor's real, unprivileged user. This is the rootless-container model of
gVisor and rootless podman, and it fixes the `I have no name!` prompt bash
showed when the guest's real (host) uid had no `/etc/passwd` entry.

## Concepts Learned

### The three pillars of fake-root presentation

1. **Virtual credential state.** Linux credentials are per-process state
   (`cred` in `task_struct`): real/effective/saved/fs uid+gid plus
   supplementary groups. The Sentry keeps its own copy
   (`crates/avisor-sentry/src/kernel/task.rs: Creds`, mirroring gVisor's
   `pkg/sentry/kernel/auth.Credentials`); `getuid`/`getresuid`/`getgroups`
   report it and the `set*id` family mutates it under the exact permission
   rules of `man 2 setuid`/`setreuid`/`setresuid` — keyed on the *virtual*
   effective uid, so a privilege drop (`setresuid(1000,1000,1000)`) is
   honored and irreversible, like native.
2. **Ownership translation at the file boundary.** The guest must see files
   it owns as `0:0`. The Stage 10 Gofer user namespace already maps
   `ns 0 ↔ real uid` — Stage 10 translated the ns ids *back* to real ids for
   presentation; Stage 17 simply stops translating back, so the guest sees
   the namespace's own view: real-user files are `0`, everything unmapped
   (host-root files, other users' groups) is the overflow id `65534`
   (nobody/nogroup) — exactly what rootless podman shows. Without the
   namespace (Landlock path), the Gofer translates explicitly
   (`real → 0`, else `65534`). `chown` accepts only virtual 0 (mapped to
   what the host kernel accepts) — chowning to an unmapped uid is `EPERM`,
   the honest rootless answer.
3. **The name resolution closes the loop.** Every real image ships a `root`
   entry in `/etc/passwd`; with `getuid() == 0`, bash's `\u`, `whoami`,
   `id -un`, and `ls -l` all resolve through it. No file injection needed —
   the identity was already in the rootfs; the ids just had to match it.

### Why not a real user namespace around the sandbox?

Same reasoning as Stage 16's namespace decision: the guest never asks the
host kernel for its ids — the Sentry answers — so a real userns would only
complicate the host-side process management (the task table, `waitpid`,
signal delivery are keyed on real tids) without changing anything the guest
can observe. The Gofer's userns (Stage 10) exists for a different reason:
it lets the *Gofer* `pivot_root` and gives the id mapping used above.

## What Was Built

- **`Creds` (`task.rs`)** — the r/e/s/fs uid+gid triples + groups; stored on
  `Process` (shared by threads, copied on fork), initialized from the spec.
- **`--user UID[:GID]`** — the initial virtual identity; default `0:0`.
- **HOME from the container's passwd.** Unless `--env HOME=...` is given,
  `spawn` reads the rootfs `/etc/passwd` through the Gofer and sets `HOME`
  to the virtual uid's home entry (fallback `/`, Docker's rule). Previously
  the supervisor's host `HOME` leaked in with the inherited environment, so
  `cd ~` failed on a host-only path even though `whoami` worked.
- **The syscall family (`misc.rs`)** — `getuid`/`geteuid`/`getgid`/`getegid`
  (removed from the CONTINUE list), `getresuid`/`getresgid`, `setuid`,
  `setgid`, `setreuid`, `setregid`, `setresuid`, `setresgid`, `setfsuid`,
  `setfsgid` (both return the previous value, per `man 2 setfsuid`),
  `getgroups`/`setgroups` (root-only, `man 2 getgroups` size semantics).
  `capget` derives from the virtual euid: root reports the full set
  effective+permitted (a fresh native root's view), non-root reports none;
  `capset` is accepted for root and untracked (documented).
- **`/proc/<pid>/status`** — `Uid:`/`Gid:`/`Groups:` lines in the kernel's
  r/e/s/fs format (`ps -o user` reads these).
- **Gofer translation (`avisor-gofer`)** — `stat_id`/`chown_target`
  rewritten for the rootless view, in both the namespaced and Landlock
  modes.
- **`SCM_CREDENTIALS` (`sock.rs`)** — Unix-socket credential messages now
  carry the *virtual* euid/egid, consistent with what `getuid` reports
  (the Stage 15 test comparing ucred against `getuid()` still passes).
- **`statx` fixes exposed by this stage** — `AT_NO_AUTOMOUNT` (what glibc's
  modern `lstat` passes; its rejection broke `ls -l` with `EINVAL`) is now
  accepted as a no-op, and `statx` answers for synthetic mounts and the
  Stage 16 container files instead of forwarding them to the Gofer.

## End-to-End Flow

```text
avisor run --root redis-rootfs /bin/bash
  prepare(): creds = Creds::root(0, 0)          (--user overrides)
  spawn():   Process.creds = prepared.creds
  guest: getuid() ──► Sentry: creds.ruid = 0 ──► bash: getpwuid(0)
                        │                         reads rootfs /etc/passwd
                        │                         → "root" → root@avisor
  guest: stat("/f") ──► Gofer fstat (ns uid 0 = real user)
                        translate_stat: 0 → 0, other → 65534
                        → guest sees root:root (own), root:nogroup (host 118)
  guest: setresuid(1000,1000,1000) ──► Sentry mutates creds (root may)
  guest: setuid(0) ──► EPERM (suid is 1000 now — the drop is real)
```

## Run and Verify

```bash
./target/debug/avisor run --root /path/to/rootfs /bin/bash
# root@avisor:/# id
# uid=0(root) gid=0(root) groups=0(root)
```

Integration tests (`cargo test --test syscalls stage17`):
`stage17_virtual_root_credentials` (the full model, C fixture `creds.c`),
`stage17_user_flag_sets_initial_credentials` (`--user 1234:5678`),
`stage17_ownership_and_proc_status` (`/proc/self/status` lines).
`stage5_misc_sweep`'s credential/capability section was updated to the new
semantics, and `stage15_unix_ancillary_semantics` now exercises the virtual
ucred path.

## Redis as the forcing function (follow-up)

Getting `redis-server` (Redis 8.10, Debian 13 rootfs) to serve from inside
the container drove five more fixes, each a real kernel-behavior lesson:

1. **`epoll_create(2)` (nr 213)** — redis's ae loop uses the legacy
   interface; only `epoll_create1` existed. Now an alias with the `man 2`
   `size > 0` validation.
2. **`epoll_wait` maxevents cap removed** — the teaching cap of 1024
   rejected redis's `maxclients + 128`; native rejects only
   `maxevents <= 0`. The write is bounded by READY events, not maxevents.
3. **The netstack pump** — smoltcp is poll-driven; nothing ingested frames
   unless the guest made socket calls, so an inbound ARP/SYN sat unanswered
   while redis slept in `epoll_wait` ("No route to host" from the host). A
   supervisor thread now drives `poll_once` on packet-fd readability plus a
   10 ms timer tick; reactor-parked socket waits observe the progress on
   their next re-check.
4. **Per-thread signal state** — glibc's `set*id` wrapper broadcasts
   SIGSETXID (32) to every thread and futex-waits for acknowledgements. The
   process-wide mask let the caller's "block everything" swallow the whole
   broadcast, and the shared pending bit coalesced N directed sends into
   one delivery — a guaranteed deadlock. `SignalState` now keeps `masks`
   per tid and thread-directed `pending_thread` (with mask inheritance at
   task instantiation, per-thread `rt_sigprocmask`/`rt_sigpending`/
   `rt_sigsuspend`, signalfd reading the caller's sets, and exec keeping
   only the surviving thread's mask).
5. **The signal kick** — virtual signals pend until the target's next
   trapped syscall, but a thread parked in a CONTINUE'd host wait (the
   setxid futex) makes none. `deliver_to` now sends a real `SIGWINCH` whose
   sandbox disposition is a no-op handler that performs one trapped
   `getpid`; the answer path delivers the pending virtual signal. The kick
   is suppressed for tasks with an in-flight notification
   (`Kernel.awaiting_answer`, maintained by the workers and the reactor):
   a real signal during a seccomp wait makes the guest syscall fail with a
   spurious EINTR (`sig_hand`) and corrupts staged deliveries
   (`sigsuspend` reactor) — both caught by the existing test suite.

The result, verified from the host:

```text
$ python3 -c 'socket.create_connection(("10.0.1.2", 6379)) ...'
PING  -> +PONG
SET k v-on-avisor -> +OK
GET k -> v-on-avisor
LPUSH list a -> :1
LRANGE list 0 -1 -> a
```

with the container started as:

```bash
sudo ip tuntap add dev mv-redis mode tap user $USER   # once
sudo ip addr add 10.0.1.1/30 dev mv-redis && sudo ip link set mv-redis up
./target/debug/avisor run --root /path/to/redis-rootfs \
    --net tap:mv-redis=10.0.1.2/30,10.0.1.1 \
    --env LC_ALL=C --env LANG=C --workdir /data \
    /usr/local/bin/redis-server --port 6379 --bind 0.0.0.0 --dir /data
```

(`LC_ALL=C` because the minimal rootfs has no generated locales and the
inherited host `LANG` makes Redis 8's startup locale check fail.)

## Known Limitations and Divergences

- **Unmapped host gids show as `nogroup` (65534).** A rootless single-entry
  id map can only cover the real user; files with another host group (e.g.
  extracted with gid 118) list as `root:nogroup`. Multi-entry maps need the
  setuid `newgidmap` helper — out of scope, and rootless podman behaves the
  same.
- **`capset` is not tracked.** Root "sets" succeed but the reported set is
  derived from the euid at `capget` time; dropping individual caps has no
  effect (documented in `misc.rs`).
- **`set*id(-1)` is a no-op success** rather than setting the overflow id —
  the lenient pre-Stage-17 reading, kept deliberately.
- **Setuid binaries confer nothing.** execve does not honor the setuid bit
  (no file-capability model); `su`/`sudo` inside the container won't elevate.
- **The guest's "root" cannot do privileged host things.** Mounts other
  than tmpfs, real `chown` to other uids, `sethostname` on the host, etc.
  stay impossible — the power is virtual, which is the point.
- **File permission checks are the host's.** Access decisions happen in the
  Gofer as the real user (owner of the rootfs); the guest's virtual uid does
  not alter them (gVisor models permission checks in the Sentry; future work).
