# Stage 8 Design Boundaries

Deliberate divergences from native Linux and from gVisor in the VFS layer.
See `docs/stages/stage-8-vfs.md` for the walkthrough and
`docs/syscalls.md` for the matrix.

## Resolution

- **Component-wise, per-mount.** The resolver walks components with native
  semantics (symlinks expand in place, `..` applies to the resolved
  directory, `ELOOP` at 40 hops, follow-final honored per syscall). This
  replaces Stage 2's string normalization and fixes its documented
  `open("link/..")` divergence.
- **One mount namespace per sandbox.** All tasks share the mount table
  (like a container); there is no per-process namespace cloning.
- **No dentry cache.** Every host component check is a 9P `Tgetattr`
  round trip. Correct but unhurried; a cache is future work.
- **The root mount confines by construction.** `..` at the root stays at
  the root; the Gofer's `RESOLVE_IN_ROOT` remains the enforcement layer
  underneath.

## Synthetic filesystems

- **procfs/sysfs/devfs enumerate** (`SynthDir` + generated dirent
  records), but content is still generated at open and never refreshed
  (the Stage 4 snapshot caveat). Directory membership is fixed:
  /proc has cpuinfo/meminfo/mounts/self/`<pid>`; /proc/`<pid>` has
  status/stat/cmdline/exe; /sys/kernel has the identity strings; /dev has
  null/zero/tty.
- **`/proc/self` is a directory alias, not a symlink** (Linux makes it a
  symlink to the pid dir); `/proc/*/exe` is a real symlink (lstat reports
  `S_IFLNK`, stat follows it in the resolver).
- **Other host processes are invisible** in /proc (`ENOENT`), as before.

## tmpfs

- **One mutex per instance** for the directory tree; file content is a
  per-inode `Mutex<Vec<u8>>`. No quotas, no size limits, no timestamp
  updates.
- **Permissions and ownership are stored, not enforced** — the sandbox
  shares one uid, so there is nothing meaningful to enforce against.
- **`mount` virtualizes tmpfs only** (`ENODEV` otherwise); the mount point
  must be an existing directory; built-in mounts (host root, proc, sys,
  dev) never unmount (`EINVAL`).
- **`umount` is `EBUSY`** while any fd in any sandbox task references the
  instance (checked by scanning the task fd tables for the instance id).
- **Hard links are `Arc` clones of the node** — inode identity is exact;
  cross-instance links and renames are `EXDEV`, like Linux across
  filesystems.
- **After `umount`, the hidden mount-point contents reappear** (the mount
  only shadowed them), and fds opened before the umount keep working
  (they hold node `Arc`s) — the same observable behavior as Linux.
