# Stage 20 — Persistent Container Lifecycle and Exec

**Milestone:** A container started with `avisor create` remains owned by a
detached per-container shim, and a second terminal can run
`avisor exec -t NAME /bin/bash` in the same Sentry-owned virtual kernel.
The new process observes the existing virtual PID namespace and shared kernel
state, while the original foreground `avisor run` workflow remains available.

## Concepts Learned

Entering a running container is not equivalent to starting another process
with the same root directory. A useful exec operation must join the existing
kernel abstractions: task table, virtual PID namespace, mounts, tmpfs files,
Unix sockets, and network stack. Starting a second Sentry would create another
isolated virtual kernel and would therefore not provide container exec
semantics.

Native container runtimes normally keep a shim or daemon alive and ask Linux
to create a process in existing kernel namespaces. gVisor instead asks the
already-running Sentry to create another task in its user-space kernel. Avisor
follows that ownership model with one detached shim per container and a small
Unix socket protocol.

This stage also demonstrates why process creation needs special care in a
multithreaded runtime. A child forked from a multithreaded Rust process may
only call async-signal-safe functions before exec because inherited locks can
remain permanently owned by vanished threads. Avisor therefore retains a
single-threaded launcher that performs the host fork, while the Sentry
authorizes and installs the requested guest image.

## What Was Built

- `avisor create --id NAME ...` starts a container under a detached
  per-container shim.
- `avisor exec NAME PROGRAM ...` passes ordinary standard I/O descriptors to
  a new process in the running container.
- `avisor exec -t NAME PROGRAM ...` creates a fresh PTY-backed interactive
  session.
- `avisor list` discovers live containers from their responsive control
  sockets, and `avisor delete NAME` requests an orderly shutdown.
- A versioned Unix `SOCK_SEQPACKET` protocol frames lifecycle requests and
  transfers descriptors with `SCM_RIGHTS`.
- A hidden launcher creates additional host tasks without forking the
  multithreaded Sentry.
- The private `SYS_AVISOR_EXEC` control trap lets the Sentry authenticate the
  launcher child and stage its ELF image through the existing Gofer.
- Managed tasks share the existing `Kernel`, virtual PID table, VFS state,
  tmpfs objects, Unix sockets, and network stack.
- The hidden launcher remains absent from guest PID and procfs views.
- Procfs enumeration and direct lookup reject the launcher's reserved PID
  zero, so tools such as `ps` show only guest processes.
- The foreground `avisor run` path continues to use its original one-shot
  lifecycle.

## End-to-End Flow

1. `avisor create` validates the container ID and forks a detached shim before
   starting runtime threads.
2. The shim prepares the root through the Gofer, starts the initial sandbox
   task, binds the container control socket, and runs the Sentry.
3. An `avisor exec` client connects to that socket and sends the executable,
   arguments, terminal mode, and standard I/O descriptors.
4. The shim sends the request to the retained single-threaded launcher.
5. The launcher forks a child that inherits the sandbox seccomp filter,
   notification listener, trampoline mappings, and process group.
6. The child invokes the private managed-exec trap instead of reading or
   loading the executable itself.
7. The Sentry verifies that the caller is an internal launcher child,
   registers a new virtual task, and asks the Gofer to open the executable and
   any ELF interpreter.
8. The reusable exec staging path maps the image, constructs its initial
   stack, installs credentials and descriptors, and resumes through the
   existing exec trampoline.
9. The process receives the next virtual PID and runs against the same
   Sentry-owned kernel resources as the initial process.
10. Its exit status returns over the control connection without terminating
    the container.

## Interactive Terminal Flow

For `exec -t`, the client allocates a PTY pair, copies the local terminal
attributes and dimensions, and sends the slave descriptor to the shim. The
managed child becomes a session leader and acquires that slave as its
controlling terminal. The client relays bytes through the PTY master, forwards
window-size changes, and restores the local terminal when the command exits.
When the detached container environment does not define them, PTY exec also
supplies `TERM=xterm-256color` and `PS1=# ` so an interactive shell visibly
signals that it is ready. Explicit environment values remain unchanged.
The Sentry also retains a duplicate of each managed process's PTY slave, so
guest `/dev/tty` opens and job-control ioctls target that process's controlling
terminal rather than the detached shim's nonexistent terminal.

Using one PTY per exec session avoids the repeated `kill(0, SIGTTIN)` loop
that occurs when an interactive shell belongs to the wrong foreground process
group. It also allows independent shells from multiple host terminals.

## Run and Verify

Build the runtime and create a long-lived container:

```sh
cargo build --workspace
./target/debug/avisor create \
    --id demo \
    --root /path/to/rootfs \
    /bin/busybox sleep 300
```

From another terminal, inspect the registry and enter the container:

```sh
./target/debug/avisor list
./target/debug/avisor exec -t demo /bin/busybox sh
```

Inside the shell, `echo $$` reports the next virtual process ID rather than a
large host PID. Delete the container after leaving the shell:

```sh
./target/debug/avisor delete demo
```

The original workflow remains valid:

```sh
./target/debug/avisor run --root /path/to/rootfs /bin/busybox sh
```

Run the focused shared-kernel test and the complete validation gates:

```sh
cargo test --test syscalls stage20_managed_exec_joins_existing_virtual_kernel -- --nocapture
cargo test --test syscalls -- --test-threads=1
cargo test --workspace --lib --bins --test trace_log -- --test-threads=1
cargo build --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

The Stage 20 integration programs verify that PID 1 can change virtual
hostname and tmpfs state, and that a later managed process receives PID 2 and
observes both changes. The BusyBox PTY smoke test additionally verifies an
interactive shell without the earlier background-terminal signal loop.

## Limitations and Divergences

- The live control sockets are the registry; there is no durable database,
  stopped state, restart operation, or global daemon.
- `create` starts the initial process immediately rather than implementing
  separate OCI create and start transitions.
- The initial process still defines container lifetime. Its exit terminates
  remaining managed exec processes.
- Exec requests inherit the container's credentials, working directory, and
  environment; per-exec overrides are not implemented yet.
- PTY disconnect handling provides hangup semantics but no detachable,
  reconnectable terminal session.
- Avisor does not implement OCI bundles or Docker/containerd APIs.
- This remains a learning runtime rather than a hardened security boundary.

The protocol, process ownership, cleanup rules, and deliberate divergences are
described in
[`docs/design/stage-20-container-lifecycle.md`](../design/stage-20-container-lifecycle.md).
The implementation landed in
[commit `46b6cc8`](https://github.com/provon/avisor/commit/46b6cc8).
