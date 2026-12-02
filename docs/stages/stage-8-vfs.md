# Stage 8 — A Real VFS Layer

**Milestone:** the busybox tmpfs round-trip works (`mount -t tmpfs none
/mnt` → write → read → `umount`, with `EBUSY` while a file is open),
`/proc` and `/dev` enumerate like real filesystems, and component-wise
path resolution matches native Linux for symlinks and `..`.

**History:** builds on the
[Stage 2 file confinement](stage-2-file-system.md) and the
[Stage 4 /proc stubs](stage-4-processes-signals-compatibility.md). This
stage's commit:
[`COMMIT_HASH`](https://github.com/hustxiaoc/microvisor/commit/COMMIT_HASH).
See the [learning plan](../LEARNING_PLAN.md#stage-8--a-real-vfs-layer) and
the [design boundaries](../design/stage-8-vfs.md).

## Concepts learned

**Path resolution is a walk, not a rewrite.** Stage 2 normalized paths as
strings: `..` popped a component without knowing what it was. That gets
`open("link/..")` wrong — Linux expands `link` first and applies `..` to
the *target's* directory. The VFS resolver walks components the way
`fs/namei.c` does: each component is looked up in the mount that owns the
path so far, symlinks are expanded in place (relative targets against the
containing directory, absolute ones against the root, `ELOOP` after 40
hops), and the final component is followed only when the caller asks
(`lstat`, `readlink`, `unlink`, `rename`, `symlink`, `link` all pass
`follow_final = false`).

**A mount table is a longest-prefix match.** Every path operation locates
its mount by the longest matching mount point; resolution re-locates after
every component, so crossing into a tmpfs (or out of it via `..`) falls
out naturally. The table is one per sandbox — a single mount namespace,
like a container — behind an `RwLock` (resolution reads, mount/umount
write).

**Synthetic filesystems become real when they enumerate.** The Stage 4
/proc stubs were open-time file generators; `ls /proc` failed because
directories could not be listed. Giving procfs/sysfs/devfs a directory
model (`SynthDir` fds + generated `linux_dirent64` records) makes them
indistinguishable from real filesystems for the operations that matter —
including the `newfstatat(fd, "", AT_EMPTY_PATH)` probe glibc's `ls` makes
after opening a directory (which is how we found the missing `SynthDir`
fstat arm: `EBADF` on `ls /proc`).

**tmpfs proves the abstraction.** A second real filesystem with no host
backing: inode identity is an `Arc` (hard links are clones), content is a
per-inode `Mutex<Vec<u8>>` (every opener shares it, like a page cache),
offsets are per open description, and `mount`/`umount2` are virtualized
with the native `EBUSY` rule. Nothing in the tmpfs code knows about the
Gofer — the VFS dispatch routes by mount, not by path prefix.

## What was built

- `vfs.rs`: the mount table and component-wise resolver (with per-mount
  `is_symlink`/`readlink`: Gofer for host, generated for procfs, node
  lookup for tmpfs).
- `tmpfs.rs`: the inode tree (`File`/`Dir`/`Symlink` nodes) plus the
  syscall glue (open/read/write/getdents/stat/mkdir/unlink/rename/symlink/
  link/truncate/chmod/chown).
- `FdEntry::SynthDir` and enumerable procfs/sysfs/devfs
  (`procfs::dir_entries` + `dirent_records`).
- `FdEntry::TmpfsFile`/`TmpfsDir` and dispatch arms in every path-taking
  handler; `mount`/`umount2` virtualization (replacing the Stage 5 EPERM
  stub).

## Run and verify

```sh
cargo build --workspace && cargo test --workspace
MICROVISOR_BUSYBOX=/tmp/bb/bin/busybox cargo test --test syscalls stage8 -- --nocapture

# manual (musl or static rootfs):
./target/debug/microvisor run --root /path/to/rootfs /bin/sh -c \
  'mkdir -p /mnt && mount -t tmpfs none /mnt && echo hi > /mnt/f && cat /mnt/f && umount /mnt'
./target/debug/microvisor run --root /path/to/rootfs /bin/ls /proc
```

## Known limitations and divergences

- **No dentry cache**: every host component check is a 9P round trip —
  correct but unhurried (a cache is future work).
- **tmpfs has no quotas, no timestamp updates, and permissions are stored
  but not enforced** (the sandbox shares one uid).
- **`mount` virtualizes tmpfs only**; proc/sysfs/devpts/bind are `ENODEV`.
- **Cross-mount renames and hard links are `EXDEV`** (like Linux between
  filesystems).
- **The root mount's `..` stays at the root** (chroot semantics); there is
  no way to escape into the host fs by construction.
