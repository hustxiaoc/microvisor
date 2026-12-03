//! The VFS layer (Stage 8): a mount table and component-wise path resolution.
//!
//! **Native mechanism.** Linux resolves a path one component at a time
//! (`fs/namei.c:link_path_walk`): each component is looked up in the
//! filesystem of the directory reached so far, symlinks are expanded in
//! place (a relative target is interpreted against the *containing*
//! directory, an absolute one against the root), `..` returns to the parent
//! dentry — crossing mount points upward — and the final component is
//! followed only when the caller asks. More than 40 symlink hops is `ELOOP`.
//!
//! **gVisor's approach.** `pkg/sentry/vfs` models this directly: a mount
//! namespace of `Mount`s, a `Dentry` tree per filesystem, and `Inode`
//! identity shared by hard links. Every filesystem (the gofer-backed host
//! fs, procfs, devpts, tmpfs) implements the same operations, so resolution
//! never special-cases a path prefix.
//!
//! **Our approach.** A [`Vfs`] is a longest-prefix mount table plus a
//! component-wise resolver with exactly the native walk semantics. The
//! mounts are the Gofer-backed host rootfs (confined by `RESOLVE_IN_ROOT`),
//! synthetic procfs/sysfs/devfs, and Sentry-side tmpfs instances. What we
//! deliberately skip: a dentry cache (every host component check is a 9P
//! round trip — correct but unhurried, fine for a learning sandbox) and
//! per-mount namespace cloning (one mount table per sandbox, like a
//! container).
//!
//! The resolver replaces Stage 2's string normalization, whose documented
//! divergence was `open("link/..")` resolving `..` against the link's
//! location instead of its target. Walking components fixes that: the
//! symlink is expanded first, and `..` applies to the resolved directory.

use std::collections::VecDeque;

use avisor_abi::errno;

use crate::handlers::Kernel;
use crate::task::Task;

/// A mounted filesystem kind.
///
/// `Clone` (like [`Vfs`] itself) so path resolution can snapshot the mount
/// table and release the `RwLock` read guard before awaiting the Gofer —
/// std's read guard is not `Send` and must never cross an `.await`
/// (Stage 21).
#[derive(Debug, Clone)]
pub enum MountKind {
    /// The Gofer-backed host rootfs (confined by `RESOLVE_IN_ROOT`).
    Host,
    /// Synthetic procfs (Stage 4 stubs, enumerable since Stage 8).
    Proc,
    /// Synthetic sysfs.
    Sys,
    /// The device filesystem: /dev/null, /dev/zero, /dev/tty.
    Dev,
    /// A Sentry-side tmpfs instance (Stage 8).
    Tmpfs(std::sync::Arc<crate::tmpfs::Tmpfs>),
    /// A read-only in-memory file bind-mounted over a single path — the
    /// virtual equivalent of kiri-init's bind-mounted /etc files
    /// (Stage 16, `crate::container`).
    BindFile(std::sync::Arc<Vec<u8>>),
    /// A /dev/null-style mask over a file (runc's `MaskedPaths`,
    /// Stage 16): opens yield the null device, reads EOF, writes vanish.
    NullMask,
}

/// One entry of the mount table.
#[derive(Debug, Clone)]
pub struct Mount {
    /// Mount point as a root-relative path ("" = the root itself).
    pub point: String,
    /// What filesystem lives here.
    pub kind: MountKind,
    /// Read-only mount: mutating operations under this point fail with
    /// `EROFS` (Stage 16; the guest's `--read-only` root and masked dirs).
    pub readonly: bool,
}

/// The result of resolving a path: which mount it landed in, and the path
/// relative to that mount's point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    /// Index into the VFS mount table.
    pub mount: usize,
    /// Mount-relative path ("" = the mount root).
    pub rel: String,
}

/// The sandbox's mount table, longest mount point first so `locate` is a
/// linear longest-prefix scan.
///
/// Cheap to clone (a handful of entries, `Arc` payloads): [`Kernel`]'s path
/// resolution clones the table, drops the read guard, then walks the clone —
/// see [`MountKind`]'s note.
#[derive(Debug, Clone)]
pub struct Vfs {
    /// The mounts, ordered for longest-prefix matching.
    mounts: Vec<Mount>,
}

impl Vfs {
    /// The default sandbox layout: synthetic /proc, /sys, /dev over the
    /// Gofer-backed host rootfs.
    pub fn new() -> Self {
        Self {
            mounts: vec![
                Mount { point: "proc".into(), kind: MountKind::Proc, readonly: true },
                Mount { point: "sys".into(), kind: MountKind::Sys, readonly: true },
                Mount { point: "dev".into(), kind: MountKind::Dev, readonly: false },
                Mount { point: String::new(), kind: MountKind::Host, readonly: false },
            ],
        }
    }

    /// The container layout (Stage 16): the default table plus the prepared
    /// mount plan (user tmpfs mounts, injected /etc files, masked paths),
    /// with the root mount honoring the spec's read-only policy.
    pub fn from_plan(plan: &[crate::container::MountPlan], read_only_root: bool) -> Self {
        let mut vfs = Self::new();
        // SAFETY-free: `new` always ends with the host root entry.
        vfs.mounts.last_mut().unwrap().readonly = read_only_root;
        for m in plan {
            let (point, kind, readonly) = match m {
                crate::container::MountPlan::Tmpfs { point } => {
                    (point.clone(), MountKind::Tmpfs(crate::tmpfs::Tmpfs::new()), false)
                }
                crate::container::MountPlan::BindFile { point, content } => {
                    (point.clone(), MountKind::BindFile(content.clone()), true)
                }
                crate::container::MountPlan::MaskDir { point } => {
                    (point.clone(), MountKind::Tmpfs(crate::tmpfs::Tmpfs::new()), true)
                }
                crate::container::MountPlan::NullMask { point } => {
                    (point.clone(), MountKind::NullMask, true)
                }
            };
            // A plan entry over an existing point (e.g. --tmpfs /proc) is
            // skipped rather than fatal: the built-in wins, matching the
            // runtime's "system mounts first" rule.
            if let Err(e) = vfs.mount(point, kind, readonly) {
                crate::trace!("container mount plan: skipping entry ({e})");
            }
        }
        vfs
    }

    /// Is `path` (root-relative) on a read-only mount? Consulted by every
    /// mutating file operation before it reaches the Gofer (Stage 16).
    pub fn readonly_at(&self, path: &str) -> bool {
        let (i, _) = self.locate(path);
        self.mounts[i].readonly
    }

    /// A snapshot of the mount table as `(absolute point, fstype, readonly)`
    /// triples, for `/proc/mounts` (Stage 16 — previously hard-coded).
    pub fn entries(&self) -> Vec<(String, &'static str, bool)> {
        self.mounts
            .iter()
            .map(|m| {
                let fstype = match &m.kind {
                    MountKind::Host => "9p",
                    MountKind::Proc => "proc",
                    MountKind::Sys => "sysfs",
                    MountKind::Dev => "devfs",
                    MountKind::Tmpfs(_) => "tmpfs",
                    MountKind::BindFile(_) => "bind",
                    // A masked file IS /dev/null (a devfs node), like runc's
                    // /dev/null bind shows the devtmpfs type.
                    MountKind::NullMask => "devfs",
                };
                let point = if m.point.is_empty() { "/".to_string() } else { format!("/{}", m.point) };
                (point, fstype, m.readonly)
            })
            .collect()
    }

    /// Which mount contains `path` (root-relative), and the path relative
    /// to its point. The host mount (empty point) matches everything.
    pub fn locate(&self, path: &str) -> (usize, String) {
        for (i, m) in self.mounts.iter().enumerate() {
            if m.point.is_empty() {
                continue;
            }
            if path == m.point {
                return (i, String::new());
            }
            if let Some(rest) = path.strip_prefix(&m.point)
                && let Some(rel) = rest.strip_prefix('/')
            {
                return (i, rel.to_string());
            }
        }
        let host = self.mounts.len() - 1;
        (host, path.to_string())
    }

    /// The mount kind at `index`.
    pub fn kind(&self, index: usize) -> &MountKind {
        &self.mounts[index].kind
    }

    /// The root-relative form of a resolved path (mount point + rel).
    pub fn full_path(&self, r: &Resolved) -> String {
        let point = &self.mounts[r.mount].point;
        if point.is_empty() {
            r.rel.clone()
        } else if r.rel.is_empty() {
            point.clone()
        } else {
            format!("{point}/{}", r.rel)
        }
    }

    /// Mount `kind` at `point` (root-relative). The point must not already
    /// be a mount point; the table stays longest-prefix sorted.
    ///
    /// # Errors
    /// `EBUSY` when `point` is already a mount point.
    pub fn mount(&mut self, point: String, kind: MountKind, readonly: bool) -> Result<(), i32> {
        if self.mounts.iter().any(|m| m.point == point) {
            return Err(errno::EBUSY);
        }
        self.mounts.push(Mount { point, kind, readonly });
        // Longest point first; the host root ("") always sorts last.
        self.mounts.sort_by_key(|m| std::cmp::Reverse(m.point.len()));
        Ok(())
    }

    /// Unmount the filesystem at `point` (exact match, non-root).
    ///
    /// # Errors
    /// `EINVAL` (no such mount, or a built-in mount).
    pub fn umount(&mut self, point: &str) -> Result<MountKind, i32> {
        let Some(index) = self.mounts.iter().position(|m| m.point == point) else {
            return Err(errno::EINVAL);
        };
        if !matches!(self.mounts[index].kind, MountKind::Tmpfs(_)) {
            return Err(errno::EINVAL); // built-ins never unmount
        }
        Ok(self.mounts.remove(index).kind)
    }

    /// Resolve `path` against `base` (a root-relative directory) with full
    /// native walk semantics: `.` and `..` handling, per-mount symlink
    /// expansion, `ELOOP` after 40 hops, and a follow-final flag (`false`
    /// for `lstat`/`readlink`/`unlink` — the final symlink is left intact).
    ///
    /// Async since Stage 21: each host-filesystem component check is a 9P
    /// round trip through the Gofer, and awaiting it yields the executor
    /// instead of pinning a worker.
    ///
    /// # Errors
    /// `ELOOP` (too many hops), `ENOENT` (a readlink target vanished),
    /// `EIO` (Gofer failure), `ENOMEM` (path too long after expansion).
    pub async fn resolve(
        &self,
        k: &Kernel,
        t: &Task,
        base: &str,
        path: &str,
        follow_final: bool,
    ) -> Result<Resolved, i32> {
        let mut queue: VecDeque<String> = path.split('/').map(str::to_string).collect();
        let mut cur = if path.starts_with('/') { String::new() } else { base.to_string() };
        let mut hops = 0;
        while let Some(comp) = queue.pop_front() {
            match comp.as_str() {
                "" | "." => continue,
                ".." => {
                    cur = parent_of(&cur);
                }
                name => {
                    let next = if cur.is_empty() { name.to_string() } else { format!("{cur}/{name}") };
                    let (mount, rel) = self.locate(&next);
                    let follow = !queue.is_empty() || follow_final;
                    if follow && self.is_symlink(k, t, mount, &rel).await? {
                        hops += 1;
                        if hops > 40 {
                            return Err(errno::ELOOP);
                        }
                        let target = self.readlink(k, t, mount, &rel).await?;
                        if target.len() + cur.len() + queue.iter().map(|c| c.len() + 1).sum::<usize>() > 4096 {
                            return Err(errno::ENAMETOOLONG);
                        }
                        if target.starts_with('/') {
                            // Absolute target: restart from the root.
                            cur = String::new();
                        }
                        // Relative target: `cur` stays at the containing
                        // directory; the target's components are walked next.
                        for c in target.split('/').rev() {
                            queue.push_front(c.to_string());
                        }
                        continue;
                    }
                    cur = next;
                }
            }
        }
        let (mount, rel) = self.locate(&cur);
        Ok(Resolved { mount, rel })
    }

    /// Is the mount-relative path a symlink in its mount? Errors from the
    /// underlying filesystem (e.g. ENOENT for a not-yet-created final
    /// component) mean "not a symlink" — the walk continues and the
    /// operation's own error surfaces later, matching Linux.
    async fn is_symlink(&self, k: &Kernel, _t: &Task, mount: usize, rel: &str) -> Result<bool, i32> {
        if rel.is_empty() {
            return Ok(false); // a mount root is a directory
        }
        match self.kind(mount) {
            MountKind::Host => {
                // Stage 9: the dentry cache collapses repeated component
                // checks; the Gofer is only asked on a miss.
                if let Some(hit) = k.dentry.get(rel) {
                    crate::trace!("dentry hit: {rel} -> symlink={hit}");
                    return Ok(hit);
                }
                let stat = k.gofer.lock().await.getattr_path(rel, true).await;
                let Ok(stat) = stat else {
                    // ENOENT (a not-yet-created component) and friends mean
                    // "not a symlink"; the operation's own error surfaces
                    // later, matching Linux. Negative results are cached too.
                    k.dentry.insert(rel, false);
                    return Ok(false);
                };
                // x86_64 struct stat: st_mode (u32) at byte offset 24.
                let mode = stat
                    .get(24..28)
                    .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
                    .unwrap_or(0);
                let is_link = mode & libc::S_IFMT == libc::S_IFLNK;
                k.dentry.insert(rel, is_link);
                Ok(is_link)
            }
            MountKind::Proc => Ok(rel == "self/exe" || rel.ends_with("/exe")),
            MountKind::Tmpfs(fs) => {
                let node = fs.lookup(rel)?;
                Ok(matches!(
                    node.as_ref().map(|n| &n.kind),
                    Some(crate::tmpfs::TmpfsKind::Symlink(_))
                ))
            }
            MountKind::Sys | MountKind::Dev | MountKind::BindFile(_) | MountKind::NullMask => Ok(false),
        }
    }

    /// Read a symlink's target within its mount.
    async fn readlink(&self, k: &Kernel, t: &Task, mount: usize, rel: &str) -> Result<String, i32> {
        match self.kind(mount) {
            MountKind::Host => k
                .gofer
                .lock()
                .await
                .readlink(rel)
                .await
                .map_err(|e| crate::handlers::errno_of(&e)),
            MountKind::Proc => {
                let who = rel.strip_suffix("/exe").ok_or(errno::ENOENT)?;
                let target = if who == "self" {
                    k.tasks
                        .lock()
                        .unwrap()
                        .get_virtual_process(t.virtual_tgid)
                } else {
                    who.parse::<i32>()
                        .ok()
                        .and_then(|pid| k.tasks.lock().unwrap().get_virtual_process(pid))
                }
                .ok_or(errno::ENOENT)?;
                let exe = target.proc_.exe.lock().unwrap().clone();
                Ok(exe)
            }
            MountKind::Tmpfs(fs) => {
                let node = fs.lookup(rel)?.ok_or(errno::ENOENT)?;
                match &node.kind {
                    crate::tmpfs::TmpfsKind::Symlink(target) => Ok(target.clone()),
                    _ => Err(errno::EINVAL),
                }
            }
            MountKind::Sys | MountKind::Dev | MountKind::BindFile(_) | MountKind::NullMask => Err(errno::ENOENT),
        }
    }
}

impl Default for Vfs {
    fn default() -> Self {
        Self::new()
    }
}

/// The parent of a root-relative path ("" stays at the root).
fn parent_of(path: &str) -> String {
    match path.rfind('/') {
        Some(0) | None => String::new(),
        Some(i) => path[..i].to_string(),
    }
}
