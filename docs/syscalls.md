# Syscall Compatibility Matrix

Per-syscall coverage of Microvisor's virtualization, updated as stages land
(see [`LEARNING_PLAN.md`](LEARNING_PLAN.md)). Each syscall handler lands
together with an integration test and an entry in this table.

Legend:

- ✅ **virtualized** — fully reimplemented by the Sentry
- 🟡 **intercepted** — trapped and answered by the supervisor, but not yet a
  real implementation (demo/transparent behavior)
- ⬜ **planned** — not trapped yet; executes natively

| Syscall    | x86_64 nr | Stage | Status          | Notes |
|------------|-----------|-------|-----------------|-------|
| `getpid`   | 39        | 0     | 🟡 intercepted  | Trapped via seccomp-notify. `demo-getpid` injects a supervisor-chosen value; `run` answers transparently with the real pid from the notification metadata. Real virtualization (virtual pid namespaces) arrives with the process model in Stage 4. |
| everything else | —    | 0     | ⬜ native       | The Stage 0 filter traps only `getpid`; all other syscalls execute natively (`SECCOMP_RET_ALLOW`). |

## Known gaps carried to later stages

- **x32 ABI leak** (Stage 1): the filter compares raw syscall numbers, so
  x32-ABI syscalls (which set `__X32_SYSCALL_BIT`, bit 30) fall through to
  ALLOW. Must be masked once the filter grows a real dispatch table.
- **Grandchild lifetime** (Stage 4): the supervisor stops when its direct
  child exits; descendants still blocked in a notification are released with
  `-ENOSYS`. Proper process-tree tracking lands with the Stage 4 process model.
