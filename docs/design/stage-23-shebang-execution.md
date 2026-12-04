# Stage 23 Design: Native Shebang Script Execution

## Native Linux Model

`execve(2)` does not require its target to be an ELF file. Linux passes the
first `BINPRM_BUF_SIZE` bytes to registered binary-format handlers.
`fs/binfmt_script.c` recognizes `#!`, extracts an interpreter path and at most
one optional argument, and restarts binary-format resolution for that
interpreter.

For this invocation:

```text
/scripts/tool tail
```

and this first line:

```text
#!/bin/interpreter one two
```

Linux constructs:

```text
argv[0] = /bin/interpreter
argv[1] = one two
argv[2] = /scripts/tool
argv[3] = tail
```

The optional text is one argument. The kernel does not split it like a shell.
Utilities such as `/usr/bin/env -S` may perform their own later splitting, but
that is interpreter behavior rather than shebang parsing.

Linux restarts binary-format lookup, so an interpreter can itself be a script.
The kernel bounds this chain and reports `ELOOP`. An absent interpreter
reports `ENOENT`; a malformed executable or unusable shebang reports
`ENOEXEC`.

## gVisor Model

gVisor's Sentry owns executable loading and implements script handling in its
exec filesystem layer. It reads the candidate through the virtual filesystem,
rewrites the argument vector, resolves the interpreter in the sandbox
namespace, and eventually loads an executable image without delegating guest
path lookup to the host kernel.

Relevant code is under
[`pkg/sentry/fsimpl/exec`](https://github.com/google/gvisor/tree/master/pkg/sentry/fsimpl/exec).

## Avisor Model

Stage 23 adds `loader/shebang.rs`, which owns only the pure policy:

- inspect at most the Linux-compatible 256-byte prefix;
- recognize `#!`;
- trim separator whitespace;
- preserve the remaining optional text as one argument;
- reject malformed or indeterminately truncated interpreter paths;
- construct the Linux argument order.

The module deliberately performs no I/O. Initial startup runs before Tokio
exists and therefore uses `P9Client::read_whole_file_blocking`; trapped
`execve(2)` uses the async 9P client. Each caller runs the same parser in an
iterative loop and reads every script and interpreter through the Gofer.

Two path forms are retained during resolution:

- a root-relative Gofer key such as `scripts/tool`, used only for confined 9P
  reads;
- a guest-visible absolute path such as `/scripts/tool`, inserted into argv.

This separation prevents an implementation detail of the 9P protocol from
leaking into guest process arguments.

An absolute interpreter is looked up from the container root. Linux also
accepts a relative interpreter token; Avisor resolves that token from the
guest process's current working directory while preserving its relative
spelling in argv.

After the loop reaches ELF, the existing loader handles `PT_LOAD`,
`PT_INTERP`, stack construction, and either initial entry or trampoline image
replacement unchanged. The process's executable metadata names the final ELF
interpreter, while argv retains every script path inserted during resolution.

## Recursion and Errors

Avisor permits four script redirects. Before a fifth redirect it returns
`ELOOP`. The count applies to redirects, not to the final ELF image.

Error behavior is:

| Condition | Result |
|---|---|
| Candidate is neither a valid script nor ELF | `ENOEXEC` |
| Shebang has no interpreter | `ENOEXEC` |
| Interpreter does not exist in the rootfs | `ENOENT` |
| More than four script redirects | `ELOOP` |
| Final ELF image does not fit staging | `E2BIG` |

A failed trapped `execve(2)` leaves the old process image intact and returns
the errno to it. Initial-launch failures are returned by the CLI before guest
code starts.

## Security Boundary

The host kernel never executes the guest script and never resolves its
interpreter. Both paths are normalized as container paths and read through the
Gofer. This preserves the Sentry/Gofer separation and prevents a directive
such as `#!/bin/sh` from selecting the host's `/bin/sh`.

## Deliberate Limitations

- Avisor does not implement general `binfmt_misc`; only ELF and `#!` scripts
  are recognized.
- Script execute-permission and set-ID details remain subject to Avisor's
  existing simplified executable-permission model.
- The parser follows the current 256-byte Linux prefix contract but does not
  reproduce every historical kernel-version whitespace quirk.
- Avisor does not interpret `/usr/bin/env -S`; if `env` exists in the rootfs,
  that program interprets its own arguments normally.

## Verification

`tests/programs/shebang_interpreter.c` prints every argv entry without shell
interpretation. `tests/syscalls.rs` verifies:

- initial script launch byte-for-byte against native Linux output;
- interpreter lookup inside a temporary rootfs;
- nested script argv ordering;
- `ENOENT` for a missing interpreter;
- `ELOOP` for an interpreter cycle.

The focused command is:

```bash
cargo test --test syscalls shebang -- --nocapture --test-threads=1
```
