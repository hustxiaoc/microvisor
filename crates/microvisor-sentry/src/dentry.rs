//! The dentry cache (Stage 9): collapsing repeated resolution round trips.
//!
//! **Why it exists.** Stage 8's component-wise resolver checks every host
//! path component for symlink-ness with a 9P `Tgetattr` round trip — a
//! five-component path costs five Gofer calls, and hot paths (the cwd, the
//! binary's libraries) pay it on every syscall. gVisor has the same problem
//! and answers it with a dentry cache
//! ([`pkg/sentry/vfs/dentry.go`](https://github.com/google/gvisor/blob/master/pkg/sentry/vfs/dentry.go)):
//! resolved name lookups are remembered so repeat walks are free.
//!
//! **Design.** A flat map from root-relative path to "is a symlink" (plus
//! negative entries for ENOENT), guarded by one mutex. Two invalidation
//! rules keep it honest:
//!
//! 1. **TTL.** The host can change files outside the sandbox at any time;
//!    entries expire after 500 ms (a learning-sandbox compromise — gVisor
//!    uses explicit invalidation plus leases, we document the window).
//! 2. **Write invalidation.** Every Gofer-mutating handler (create, mkdir,
//!    unlink, rename, symlink, link, chmod, chown, truncate, setattr)
//!    invalidates the affected path and, for directory changes, its whole
//!    subtree; mount/umount invalidates everything.
//!
//! The cache only answers the resolver's *symlink check*; `stat` and
//! friends still go to the Gofer, so a stale entry can never fabricate
//! file content — the worst case is a stale symlink bit for up to the TTL,
//! and write invalidation closes the common case.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long a cached entry is trusted against host-side changes.
const TTL: Duration = Duration::from_millis(500);

/// One cached lookup.
struct Entry {
    /// Whether the path is a symlink (false includes "does not exist" —
    /// negative caching, so create-heavy workloads also collapse).
    is_symlink: bool,
    /// When the entry stops being trusted.
    expires: Instant,
}

/// The cache. One per sandbox, inside the [`crate::handlers::Kernel`].
#[derive(Default)]
pub struct DentryCache {
    /// path → entry.
    entries: Mutex<HashMap<String, Entry>>,
}

impl DentryCache {
    /// A cached answer, if present and unexpired.
    pub fn get(&self, path: &str) -> Option<bool> {
        let entries = self.entries.lock().unwrap();
        let entry = entries.get(path)?;
        if entry.expires < Instant::now() {
            return None;
        }
        Some(entry.is_symlink)
    }

    /// Record a lookup result.
    pub fn insert(&self, path: &str, is_symlink: bool) {
        self.entries.lock().unwrap().insert(
            path.to_string(),
            Entry {
                is_symlink,
                expires: Instant::now() + TTL,
            },
        );
    }

    /// Invalidate `path` and everything under it (a directory changed).
    pub fn invalidate(&self, path: &str) {
        let mut entries = self.entries.lock().unwrap();
        let prefix = format!("{path}/");
        entries.retain(|p, _| p != path && !p.starts_with(&prefix));
    }

    /// Invalidate everything (mount/umount changes the table itself).
    pub fn invalidate_all(&self) {
        self.entries.lock().unwrap().clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hit_miss_and_expiry() {
        let c = DentryCache::default();
        assert_eq!(c.get("a/b"), None);
        c.insert("a/b", true);
        assert_eq!(c.get("a/b"), Some(true));
        // Expired entries miss.
        c.entries.lock().unwrap().get_mut("a/b").unwrap().expires =
            Instant::now() - Duration::from_millis(1);
        assert_eq!(c.get("a/b"), None);
    }

    #[test]
    fn invalidate_subtree() {
        let c = DentryCache::default();
        c.insert("d", false);
        c.insert("d/x", false);
        c.insert("d/x/y", true);
        c.insert("e", false);
        c.invalidate("d");
        assert_eq!(c.get("d"), None);
        assert_eq!(c.get("d/x"), None);
        assert_eq!(c.get("d/x/y"), None);
        assert_eq!(c.get("e"), Some(false));
    }
}
