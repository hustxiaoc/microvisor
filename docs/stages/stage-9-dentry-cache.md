# Stage 9 — Dentry Cache

**Milestone:** repeated path resolutions collapse — 57 saved Gofer round
trips across three `cat /etc/os-release` runs (trace-verified), with the
full suite green.

**History:** builds on the [Stage 8 VFS resolver](stage-8-vfs.md). This
stage's commit:
[`16dbb2a`](https://github.com/hustxiaoc/microvisor/commit/16dbb2a).

## Concepts learned

**A component-wise resolver pays per component.** Stage 8's resolver checks
every host path component for symlink-ness with a 9P `Tgetattr` round trip.
A five-component path costs five Gofer calls, and hot paths (the cwd, the
dynamic loader's library lookups) pay it on every syscall. gVisor has the
same shape and answers it with a dentry cache: resolved name lookups are
remembered so repeat walks are free.

**Cache coherence without a kernel.** A real dentry cache is invalidated by
the kernel on every namespace change. Ours has two rules instead: a 500 ms
TTL (the host can change files outside the sandbox at any time — a
documented window), and explicit invalidation on every Gofer-mutating
handler (create, mkdir, unlink, rename, symlink, link) plus mount/umount
(invalidate-all). Only the resolver's *symlink bit* is cached — stat and
content still go to the Gofer, so a stale entry can never fabricate file
content; the worst case is a stale symlink bit for up to the TTL.

## What was built

- `dentry.rs`: a flat `HashMap<path, {is_symlink, expires}>` with
  hit/miss/expiry and subtree invalidation, unit-tested.
- The resolver's Host `is_symlink` consults it (with a `dentry hit` trace
  line); invalidation is wired into every namespace mutation.

## Run and verify

```sh
cargo test --workspace
RUST_LOG=microvisor=trace ./target/debug/microvisor run --root ROOT /bin/sh \
  -c 'cat /etc/os-release >/dev/null; cat /etc/os-release >/dev/null' 2>&1 | grep -c "dentry hit"
```

## Known limitations

- The TTL is a coherence window against host-side changes (documented);
  sandbox-side mutations invalidate immediately.
- Only the symlink bit is cached; a full stat cache is future work.
