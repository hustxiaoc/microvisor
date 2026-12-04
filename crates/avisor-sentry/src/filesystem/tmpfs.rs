//! tmpfs (Stage 8): a Sentry-side in-memory filesystem — the VFS's proof
//! that the mount abstraction works.
//!
//! **Native mechanism.** tmpfs is a filesystem with no backing store: inodes
//! live in page cache, directories are name→inode maps, and everything
//! vanishes at unmount. `mount -t tmpfs none /mnt` asks the kernel for a new
//! instance; `umount` refuses with `EBUSY` while files are open.
//!
//! **gVisor's approach.** `pkg/sentry/fsimpl/tmpfs` implements the full VFS
//! interface against Sentry-owned memory — no gofer involvement at all.
//!
//! **Our approach.** A [`Tmpfs`] is an inode tree behind one mutex: each
//! [`TmpfsNode`] is a file (shared `Mutex<Vec<u8>>` content), a directory
//! (name → node map), or a symlink. Hard links are `Arc` clones of the same
//! node — inode identity for free. Open fds hold the node `Arc` plus a
//! per-open-description offset (dup/fork share the description, matching
//! Linux). Content never touches the Gofer or the host.
//!
//! Documented simplifications: no quotas or size limits, no atime/mtime
//! updates, permissions stored but not enforced (the sandbox shares one
//! uid), and `umount` is `EBUSY` only while fds reference the instance.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use avisor_abi::errno;

/// One tmpfs instance. `id` distinguishes instances for the `umount` EBUSY
/// check (fds record which instance they belong to).
#[derive(Debug)]
pub struct Tmpfs {
    /// Instance id (from a global counter).
    pub id: u64,
    /// The root directory node.
    root: Mutex<Arc<TmpfsNode>>,
    /// Inode counter.
    next_ino: AtomicU64,
}

/// One inode.
#[derive(Debug)]
pub struct TmpfsNode {
    /// Inode number (unique per instance).
    pub ino: u64,
    /// Permission bits (stored, not enforced — documented). Atomic so
    /// chmod can update a shared node.
    pub mode: std::sync::atomic::AtomicU32,
    /// Owner (stored, not enforced).
    pub uid: std::sync::atomic::AtomicU32,
    /// Group (stored, not enforced).
    pub gid: std::sync::atomic::AtomicU32,
    /// What the inode holds.
    pub kind: TmpfsKind,
}

/// The three inode shapes.
#[derive(Debug)]
pub enum TmpfsKind {
    /// A regular file: shared content (the inode is the page cache).
    File(Mutex<Vec<u8>>),
    /// A directory: name → child node.
    Dir(Mutex<BTreeMap<String, Arc<TmpfsNode>>>),
    /// A symlink: the target, stored verbatim.
    Symlink(String),
}

/// One instance-wide id source.
static NEXT_FS_ID: AtomicU64 = AtomicU64::new(1);

impl Tmpfs {
    /// A fresh, empty instance.
    pub fn new() -> Arc<Self> {
        let id = NEXT_FS_ID.fetch_add(1, Ordering::Relaxed);
        let root = Arc::new(TmpfsNode {
            ino: 1,
            mode: std::sync::atomic::AtomicU32::new(0o777),
            uid: std::sync::atomic::AtomicU32::new(0),
            gid: std::sync::atomic::AtomicU32::new(0),
            kind: TmpfsKind::Dir(Mutex::new(BTreeMap::new())),
        });
        Arc::new(Self {
            id,
            root: Mutex::new(root),
            next_ino: AtomicU64::new(2),
        })
    }

    fn alloc_ino(&self) -> u64 {
        self.next_ino.fetch_add(1, Ordering::Relaxed)
    }

    /// The root node (for mounting checks and the umount EBUSY scan).
    pub fn root_node(&self) -> Arc<TmpfsNode> {
        Arc::clone(&self.root.lock().unwrap())
    }

    /// Walk a mount-relative path to its node. `Ok(None)` when any component
    /// is missing; `Err(ENOTDIR)` when a non-final component is not a dir.
    pub fn lookup(&self, rel: &str) -> Result<Option<Arc<TmpfsNode>>, i32> {
        let mut cur = self.root_node();
        if rel.is_empty() {
            return Ok(Some(cur));
        }
        for comp in rel.split('/') {
            let TmpfsKind::Dir(children) = &cur.kind else {
                return Err(errno::ENOTDIR);
            };
            let next = children.lock().unwrap().get(comp).cloned();
            match next {
                Some(node) => cur = node,
                None => return Ok(None),
            }
        }
        Ok(Some(cur))
    }

    /// Walk to the parent directory of `rel`, returning it and the final
    /// component name. `Err(ENOENT)` when the parent is missing.
    fn lookup_parent(&self, rel: &str) -> Result<(Arc<TmpfsNode>, String), i32> {
        let (parent, name) = match rel.rsplit_once('/') {
            Some((p, n)) => (p, n),
            None => ("", rel),
        };
        if name.is_empty() {
            return Err(errno::EINVAL);
        }
        let node = self.lookup(parent)?.ok_or(errno::ENOENT)?;
        if !matches!(node.kind, TmpfsKind::Dir(_)) {
            return Err(errno::ENOTDIR);
        }
        Ok((node, name.to_string()))
    }

    /// Create a file node at `rel` (`O_CREAT` semantics: existing is fine).
    ///
    /// # Errors
    /// `ENOENT` (parent missing), `ENOTDIR`, `EISDIR` (existing is a dir).
    pub fn create_file(&self, rel: &str, mode: u32) -> Result<Arc<TmpfsNode>, i32> {
        let (parent, name) = self.lookup_parent(rel)?;
        let TmpfsKind::Dir(children) = &parent.kind else {
            return Err(errno::ENOTDIR);
        };
        let mut children = children.lock().unwrap();
        if let Some(existing) = children.get(&name) {
            if matches!(existing.kind, TmpfsKind::Dir(_)) {
                return Err(errno::EISDIR);
            }
            return Ok(Arc::clone(existing));
        }
        let node = Arc::new(TmpfsNode {
            ino: self.alloc_ino(),
            mode: std::sync::atomic::AtomicU32::new(mode),
            uid: std::sync::atomic::AtomicU32::new(0),
            gid: std::sync::atomic::AtomicU32::new(0),
            kind: TmpfsKind::File(Mutex::new(Vec::new())),
        });
        children.insert(name, Arc::clone(&node));
        Ok(node)
    }

    /// `mkdir` at `rel`.
    ///
    /// # Errors
    /// `EEXIST`, `ENOENT` (parent missing), `ENOTDIR`.
    pub fn mkdir(&self, rel: &str, mode: u32) -> Result<(), i32> {
        let (parent, name) = self.lookup_parent(rel)?;
        let TmpfsKind::Dir(children) = &parent.kind else {
            return Err(errno::ENOTDIR);
        };
        let mut children = children.lock().unwrap();
        if children.contains_key(&name) {
            return Err(errno::EEXIST);
        }
        children.insert(
            name,
            Arc::new(TmpfsNode {
                ino: self.alloc_ino(),
                mode: std::sync::atomic::AtomicU32::new(mode),
                uid: std::sync::atomic::AtomicU32::new(0),
                gid: std::sync::atomic::AtomicU32::new(0),
                kind: TmpfsKind::Dir(Mutex::new(BTreeMap::new())),
            }),
        );
        Ok(())
    }

    /// `symlink(target, rel)`.
    ///
    /// # Errors
    /// `EEXIST`, `ENOENT` (parent missing).
    pub fn symlink(&self, target: &str, rel: &str) -> Result<(), i32> {
        let (parent, name) = self.lookup_parent(rel)?;
        let TmpfsKind::Dir(children) = &parent.kind else {
            return Err(errno::ENOTDIR);
        };
        let mut children = children.lock().unwrap();
        if children.contains_key(&name) {
            return Err(errno::EEXIST);
        }
        children.insert(
            name,
            Arc::new(TmpfsNode {
                ino: self.alloc_ino(),
                mode: std::sync::atomic::AtomicU32::new(0o777),
                uid: std::sync::atomic::AtomicU32::new(0),
                gid: std::sync::atomic::AtomicU32::new(0),
                kind: TmpfsKind::Symlink(target.to_string()),
            }),
        );
        Ok(())
    }

    /// `unlink`/`rmdir` at `rel` (`dir` selects rmdir semantics).
    ///
    /// # Errors
    /// `ENOENT`, `EISDIR` (dir without rmdir), `ENOTDIR` (file with rmdir).
    pub fn unlink(&self, rel: &str, dir: bool) -> Result<(), i32> {
        let (parent, name) = self.lookup_parent(rel)?;
        let TmpfsKind::Dir(children) = &parent.kind else {
            return Err(errno::ENOTDIR);
        };
        let mut children = children.lock().unwrap();
        let Some(node) = children.get(&name) else {
            return Err(errno::ENOENT);
        };
        let is_dir = matches!(node.kind, TmpfsKind::Dir(_));
        if is_dir && !dir {
            return Err(errno::EISDIR);
        }
        if !is_dir && dir {
            return Err(errno::ENOTDIR);
        }
        children.remove(&name);
        Ok(())
    }

    /// `rename(old, new)` within the instance.
    ///
    /// # Errors
    /// `ENOENT` (old missing), `EEXIST`-free (rename replaces, like Linux).
    pub fn rename(&self, old: &str, new: &str) -> Result<(), i32> {
        let (oparent, oname) = self.lookup_parent(old)?;
        let (nparent, nname) = self.lookup_parent(new)?;
        let TmpfsKind::Dir(ochildren) = &oparent.kind else {
            return Err(errno::ENOTDIR);
        };
        let TmpfsKind::Dir(nchildren) = &nparent.kind else {
            return Err(errno::ENOTDIR);
        };
        let node = ochildren
            .lock()
            .unwrap()
            .remove(&oname)
            .ok_or(errno::ENOENT)?;
        nchildren.lock().unwrap().insert(nname, node);
        Ok(())
    }

    /// `link(old, new)` — a hard link is an `Arc` clone of the node.
    ///
    /// # Errors
    /// `ENOENT` (old missing), `EEXIST`, `EPERM` (linking a directory).
    pub fn link(&self, old: &str, new: &str) -> Result<(), i32> {
        let node = self.lookup(old)?.ok_or(errno::ENOENT)?;
        if matches!(node.kind, TmpfsKind::Dir(_)) {
            return Err(errno::EPERM);
        }
        let (parent, name) = self.lookup_parent(new)?;
        let TmpfsKind::Dir(children) = &parent.kind else {
            return Err(errno::ENOTDIR);
        };
        let mut children = children.lock().unwrap();
        if children.contains_key(&name) {
            return Err(errno::EEXIST);
        }
        children.insert(name, node);
        Ok(())
    }
}

impl Default for Tmpfs {
    fn default() -> Self {
        let id = NEXT_FS_ID.fetch_add(1, Ordering::Relaxed);
        let root = Arc::new(TmpfsNode {
            ino: 1,
            mode: std::sync::atomic::AtomicU32::new(0o777),
            uid: std::sync::atomic::AtomicU32::new(0),
            gid: std::sync::atomic::AtomicU32::new(0),
            kind: TmpfsKind::Dir(Mutex::new(BTreeMap::new())),
        });
        Self {
            id,
            root: Mutex::new(root),
            next_ino: AtomicU64::new(2),
        }
    }
}

// ---------------------------------------------------------------------------
// Syscall glue (called from the handler dispatch when a path lands in tmpfs)
// ---------------------------------------------------------------------------

use crate::child_mem;
use crate::fs::FdEntry;
use crate::handlers::{Kernel, errno_of};
use crate::seccomp::Response;
use crate::task::Task;

/// Build the raw 144-byte `struct stat` for a node (real inode number and
/// permission bits; timestamps are zero — documented).
pub fn stat_of(node: &TmpfsNode) -> Vec<u8> {
    // SAFETY: zeroed stat is a valid value to fill fields of.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let type_bits = match &node.kind {
        TmpfsKind::File(_) => libc::S_IFREG,
        TmpfsKind::Dir(_) => libc::S_IFDIR,
        TmpfsKind::Symlink(_) => libc::S_IFLNK,
    };
    st.st_mode = (type_bits | node.mode.load(Ordering::Relaxed)) as libc::mode_t;
    st.st_ino = node.ino;
    st.st_nlink = 1;
    st.st_uid = node.uid.load(Ordering::Relaxed);
    st.st_gid = node.gid.load(Ordering::Relaxed);
    if let TmpfsKind::File(content) = &node.kind {
        st.st_size = content.lock().unwrap().len() as i64;
    }
    // SAFETY: reading the bytes of a valid struct stat.
    unsafe {
        std::slice::from_raw_parts(
            &st as *const libc::stat as *const u8,
            size_of::<libc::stat>(),
        )
    }
    .to_vec()
}

/// `openat` landing in a tmpfs: create-or-open a file, or open a directory.
pub fn open(_k: &Kernel, t: &Task, fs: Arc<Tmpfs>, rel: &str, flags: u32, mode: u32) -> Response {
    let cloexec = flags & avisor_abi::poll::O_CLOEXEC != 0;
    // F_GETFL reports the immutable access mode together with mutable status
    // flags. Keep all three even though tmpfs performs access checks itself.
    let status = flags
        & (libc::O_ACCMODE as u32 | avisor_abi::poll::O_NONBLOCK | avisor_abi::poll::O_APPEND);
    let accmode = flags & 0o3;
    let node = match fs.lookup(rel) {
        Ok(Some(n)) => n,
        Ok(None) => {
            if flags & (libc::O_CREAT as u32) == 0 {
                return Response::ReturnErrno(errno::ENOENT);
            }
            let mode = mode & !*t.proc_.umask.lock().unwrap();
            match fs.create_file(rel, mode) {
                Ok(n) => n,
                Err(e) => return Response::ReturnErrno(e),
            }
        }
        Err(e) => return Response::ReturnErrno(e),
    };
    match &node.kind {
        TmpfsKind::Symlink(_) => {
            // The resolver follows symlinks; reaching one here means
            // O_NOFOLLOW asked for the link itself — Linux says ELOOP.
            Response::ReturnErrno(errno::ELOOP)
        }
        TmpfsKind::Dir(_) => {
            if accmode != libc::O_RDONLY as u32 && accmode != (libc::O_PATH as u32) {
                return Response::ReturnErrno(errno::EISDIR);
            }
            let fd = t.proc_.files.lock().unwrap().install_flags(
                FdEntry::TmpfsDir {
                    fs_id: fs.id,
                    node,
                    desc: Arc::new(Mutex::new(0)),
                },
                cloexec,
                status,
            );
            Response::ReturnValue(i64::from(fd))
        }
        TmpfsKind::File(content) => {
            if flags & (libc::O_TRUNC as u32) != 0 && accmode != libc::O_RDONLY as u32 {
                content.lock().unwrap().clear();
            }
            let fd = t.proc_.files.lock().unwrap().install_flags(
                FdEntry::TmpfsFile {
                    fs_id: fs.id,
                    node,
                    desc: Arc::new(Mutex::new(0)),
                },
                cloexec,
                status,
            );
            Response::ReturnValue(i64::from(fd))
        }
    }
}

/// `read` on a tmpfs file: copy from the inode's content at the
/// description's offset.
pub fn read(t: &Task, node: &TmpfsNode, desc: &Mutex<u64>, buf: u64, count: u64) -> Response {
    let TmpfsKind::File(content) = &node.kind else {
        return Response::ReturnErrno(errno::EISDIR);
    };
    let content = content.lock().unwrap();
    let mut offset = desc.lock().unwrap();
    if *offset >= content.len() as u64 {
        return Response::ReturnValue(0);
    }
    let n = (count as usize).min(content.len() - *offset as usize);
    let chunk = content[*offset as usize..*offset as usize + n].to_vec();
    *offset += n as u64;
    drop(content);
    match child_mem::write(t.mem_pid(), buf, &chunk) {
        Ok(()) => Response::ReturnValue(n as i64),
        Err(e) => Response::ReturnErrno(errno_of(&e)),
    }
}

/// `write` on a tmpfs file: extend/overwrite the inode's content at the
/// description's offset (shared by every opener, like a real page cache).
pub fn write(_t: &Task, node: &TmpfsNode, desc: &Mutex<u64>, data: &[u8]) -> Response {
    let TmpfsKind::File(content) = &node.kind else {
        return Response::ReturnErrno(errno::EISDIR);
    };
    let mut content = content.lock().unwrap();
    let mut offset = desc.lock().unwrap();
    let start = *offset as usize;
    let end = start + data.len();
    if end > content.len() {
        content.resize(end, 0);
    }
    content[start..end].copy_from_slice(data);
    *offset = end as u64;
    Response::ReturnValue(data.len() as i64)
}

/// Directory entries of a directory node (for getdents64).
///
/// # Errors
/// `ENOTDIR` when the node is not a directory.
pub fn readdir_node(node: &TmpfsNode) -> Result<Vec<(String, crate::procfs::EntryKind)>, i32> {
    let TmpfsKind::Dir(children) = &node.kind else {
        return Err(errno::ENOTDIR);
    };
    Ok(children
        .lock()
        .unwrap()
        .iter()
        .map(|(name, node)| {
            let kind = match &node.kind {
                TmpfsKind::File(_) => crate::procfs::EntryKind::File,
                TmpfsKind::Dir(_) => crate::procfs::EntryKind::Dir,
                TmpfsKind::Symlink(_) => crate::procfs::EntryKind::Link,
            };
            (name.clone(), kind)
        })
        .collect())
}
