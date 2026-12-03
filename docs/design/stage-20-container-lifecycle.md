# Stage 20 Design: Persistent Container Lifecycle and Exec

## Problem

`avisor run` deliberately owns one sandbox until that sandbox exits. The
foreground process owns the seccomp notification listener, Sentry `Kernel`,
virtual task table, Gofer connection, pending-syscall reactor, network stack,
and PID lifecycle tracer. A second `avisor run` process cannot reconstruct or
join those objects, even when it uses the same root directory.

Native Linux solves `docker exec` by asking a long-lived runtime to clone a
process into an existing set of kernel namespaces. gVisor's runsc asks the
existing Sentry to create a task in its existing virtual kernel instead:
<https://github.com/google/gvisor/tree/master/runsc/container>.

Stage 20 follows the gVisor ownership model through a persistent
**per-container shim**. The shim owns one running Sentry and its control
socket after the creating CLI exits. No global daemon is required for this
milestone. The existing foreground `avisor run` path remains available and
unchanged.

## User Interface

The lifecycle commands are:

```text
avisor create --id NAME [container flags] PROGRAM [ARG...]
avisor exec [-t] NAME PROGRAM [ARG...]
avisor list
avisor delete NAME
```

`create` starts the initial process in a detached shim and returns after the
shim, Gofer, filter, and Sentry listener are ready. `exec` creates an
additional process in the same Sentry-owned virtual kernel. `-t` allocates a
fresh pseudoterminal whose controlling side is relayed to the invoking CLI
session.

The readiness pipe carries either success or the startup error text. This is
necessary because the detached shim has already redirected stderr to
`/dev/null`; forwarding the error preserves diagnostics such as a busy TAP
attachment instead of exposing an unrelated readiness-pipe EOF.

## Process Ownership

The `create` CLI forks a dedicated shim before either process starts threads.
This is load-bearing: `supervisor::spawn_managed` forks a Gofer and sandbox
launcher, and Rust cannot safely allocate or take inherited locks in a child
forked from an arbitrary multithreaded process.

The shim prepares and starts one sandbox, then runs the Sentry worker pool,
reactor, network pump, lifecycle tracer, and control loop. Later CLI requests
connect directly to that container's socket. The shim handles no rootfs I/O;
it forwards process requests into the Sentry, which continues to use the
Gofer.

## Control Protocol

The public shim protocol uses length-prefixed frames over Unix
`SOCK_SEQPACKET` sockets. Each frame starts with a version and opcode followed
by explicitly sized UTF-8 strings and string vectors. The protocol is private
to this learning runtime; it is intentionally small rather than a stable API.

Interactive descriptors are transferred with `SCM_RIGHTS`. The CLI creates a
PTY pair for `exec -t`, sends the slave descriptor to the shim, and relays the
master to its own terminal. Non-interactive exec transfers duplicated
stdin/stdout/stderr descriptors instead.

## Creating an Additional Guest Process

A second host-side `avisor run` is not an exec implementation: it would create
a second virtual PID namespace, VFS, tmpfs set, Unix-socket namespace, network
stack, and task table.

Instead, the running shim asks a trusted launcher task retained inside the
sandbox process tree to fork a new host task. The child inherits:

- the sandbox's seccomp filter and shared notification listener;
- the fixed exec/signal staging mapping;
- the Sentry trampoline and virtual-memory reservation layout; and
- the sandbox process group and lifecycle tracing relationship.

Before releasing the child, the Sentry creates a fresh `Process` object that
shares sandbox-wide kernel resources but starts with the requested stdio,
credentials, cwd, environment, and executable image. The existing exec
staging trampoline installs the ELF image through the Gofer. The task table
then assigns a new virtual PID. This is a new process in the existing virtual
kernel, not an in-place `execve` of the container's initial process.

The launcher is a runtime implementation detail and is never visible in the
virtual PID namespace or `/proc`. Its reserved virtual PID zero is excluded
from procfs directory enumeration and direct `/proc/0` lookup by the same
guest-visibility predicate used for virtual process lookup.

## Terminal Semantics

Each `exec -t` process receives its own pseudoterminal session. The CLI:

1. copies its terminal size and derives canonical, echo-enabled interactive
   termios for the PTY slave;
2. switches its local terminal to raw mode;
3. relays bytes in both directions;
4. forwards resize events; and
5. restores its terminal on every normal exit path.

The PTY belongs to the exec process rather than the container's initial
terminal. Therefore several sessions can interact with different shells
without stealing one shared foreground process group.

A detached `create` invocation may not carry interactive shell variables.
For PTY-backed exec only, the shim therefore supplies `TERM=xterm-256color`
and `PS1=# ` when those names are absent from the container environment.
Explicit container environment values always win, and non-interactive exec
does not receive these defaults.

While a managed child is blocked in the private exec trap, the Sentry
duplicates its PTY slave with `pidfd_getfd(2)` and retains that descriptor as
process terminal state. A later guest `open(\"/dev/tty\")` duplicates this
task-specific descriptor instead of opening `/dev/tty` in the detached shim,
which has no controlling terminal. Terminal process-group ioctls continue to
use Sentry-owned virtual process-group and session IDs. This is necessary
because Linux refuses foreground-group operations from the detached Sentry,
which is outside the managed exec's host terminal session.

## Failure and Cleanup

- Disconnecting an attached CLI sends a hangup to that exec session but does
  not stop the container.
- Exiting the initial process stops the container in this stage, matching the
  existing `run` lifetime rule. Remaining exec processes receive `SIGKILL`.
- Shim death kills its sandbox process group and Gofer through the existing
  parent-death and shutdown paths.
- A duplicate container ID, invalid transition, malformed frame, or missing
  executable returns a structured error and does not alter registry state.

## Deliberate Divergences

- There is no durable registry or stopped state. Live Unix socket files are
  the registry, and `create` starts immediately.
- Avisor does not implement OCI bundles or the Docker/containerd APIs.
- Exec credentials, cwd, and environment initially inherit the container
  defaults. Per-exec overrides are a later compatibility extension.
- This remains a learning runtime, not a hardened security boundary.
