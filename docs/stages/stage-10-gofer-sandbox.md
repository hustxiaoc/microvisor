# Stage 10 — Sandboxing the Gofer

**Milestone:** the Gofer runs namespace-confined on this host (Landlock is
not compiled into the bsk 5.15 kernel), the full suite passes against the
confined Gofer, and `ls -ln` in the guest shows files owned by the real
uid, not root.

**History:** closes the gap documented in
[`security-boundary.md`](../design/security-boundary.md) since Stage 5. This
stage's commit:
[`dbe3d8d`](https://github.com/hustxiaoc/microvisor/commit/dbe3d8d).

## Concepts learned

**Self-applied confinement is not a boundary.** `RESOLVE_IN_ROOT` works
because the Gofer chooses to apply it; a compromised Gofer could stop
choosing. gVisor's answer is a stripped mount namespace built by the
privileged `runsc`. The rootless answers, in preference order:

1. **Landlock** (Linux 5.13+): the Gofer restricts *itself* to the rootfs
   with a ruleset — the kernel enforces it, no privilege needed. The ABI is
   probed at runtime (`REFER` needs 5.14, `TRUNCATE` 5.15). Not every
   kernel compiles it — this host's bsk kernel answers `ENOSYS`.
2. **User+mount namespace pivot_root** (bubblewrap-style): `unshare(CLONE_NEWUSER)`
   grants `CAP_SYS_ADMIN` inside a fresh namespace; the Gofer builds a
   private mount namespace, bind-mounts the rootfs, `pivot_root`s into it,
   and detaches the old root. The host filesystem ceases to exist for the
   Gofer.

**The overflow-uid trap.** Inside a fresh user namespace, before `uid_map`
is written, `getuid()` reports 65534 (the overflow uid) — and writing
`"0 65534 1"` to `uid_map` is exactly what the kernel refuses with `EPERM`.
Capture the real ids *before* `unshare`. (The unit test passed vacuously
until this was fixed: the skip path masked the failure — now it asserts
real success.)

**Namespace uid translation.** Inside the user namespace only uid 0 is
mapped (to the real uid outside). Two consequences handled at the 9P
boundary: `chown(real-uid)` would `EPERM` (translate to 0; other ids are
`EPERM`, matching unprivileged native semantics), and stat would show every
file as root-owned (translate 0 → real id, overflow → 0).

## What was built

- `landlock.rs`: ABI probe, ruleset, path-beneath rule, restrict; a
  fork-based unit test (skips cleanly where Landlock is absent).
- `sandbox.rs`: the userns+mountns pivot; a fork-based unit test that
  asserts real confinement on this host.
- `confine()` in `serve()`: Landlock → pivot → plain-9P fallback, with
  logging; uid translation in the chown and getattr paths.

## Run and verify

```sh
cargo test -p microvisor-gofer          # the two confinement unit tests
RUST_LOG=microvisor=trace ./target/debug/microvisor run --root ROOT /bin/true 2>&1 | grep gofer:
# → "namespace-confined (user+mount ns, pivot_root)" on this host
```

## Known limitations

- The fallback (neither Landlock nor user namespaces) is plain 9P
  confinement — logged, documented, and the reason the 9P layer stays the
  primary boundary.
- The namespace is per-Gofer; the sandbox processes themselves are not
  namespaced (that is the Stage 4 design: real ids, real process groups).
