# Stage 23 — Native Shebang Script Execution

## Concepts Learned

A script is executable because `execve(2)` recognizes a binary format, not
because a shell always retries failed execution. Linux's `binfmt_script`
handler reads `#!`, selects another executable, and rewrites argv before
restarting binary-format lookup.

This distinction matters for JavaScript, Python, npm, and other non-shell
launchers. Falling back to `/bin/sh` after `ENOEXEC` can make a JavaScript file
look like a broken shell script. Correct shebang support must happen in the
Sentry's executable loader.

The kernel also treats all non-whitespace text after the interpreter path as
one optional argument. It does not apply quotes, escapes, variable expansion,
or ordinary shell tokenization.

## What Was Built

- Added a documented shebang parser shared by every executable-loading path.
- Matched Linux's 256-byte binary-parameter inspection boundary.
- Implemented interpreter, optional-argument, script-path, and trailing-argv
  rewriting.
- Added iterative nested-script resolution with a four-redirect limit.
- Resolved relative interpreter tokens from the guest working directory.
- Kept separate guest-visible and root-relative Gofer path forms.
- Added script support to direct `avisor run`, managed external exec, and
  trapped guest `execve(2)`.
- Preserved the existing ELF, dynamic-linker, staging, and trampoline paths.
- Added native-comparison and errno integration coverage.

## End-to-End Walkthrough

Given:

```text
#!/usr/bin/python3 -I
```

at `/app/tool.py`, and an original argument vector:

```text
["/app/tool.py", "input.txt"]
```

Avisor performs these steps:

1. Normalize `/app/tool.py` to the Gofer key `app/tool.py`.
2. Read the script through 9P; the Sentry never opens the host path.
3. Parse `/usr/bin/python3` plus the single optional argument `-I`.
4. Rewrite argv to:

   ```text
   ["/usr/bin/python3", "-I", "/app/tool.py", "input.txt"]
   ```

5. Normalize the interpreter to `usr/bin/python3` and read it through 9P.
6. If it is another script, repeat steps 3–5 within the recursion bound.
7. Parse the final ELF and its `PT_INTERP`, if any.
8. Build the initial stack with the rewritten argv.
9. Either enter it during initial launch or publish it to the existing
   in-process exec trampoline.

For a trapped `execve(2)`, every failure occurs before staging is published.
The old image therefore continues and observes `ENOEXEC`, `ENOENT`, `ELOOP`,
or another loader errno.

## Run and Verify

Build and lint:

```bash
cargo build
cargo clippy --workspace --all-targets -- -D warnings
```

Run the Stage 23 tests:

```bash
cargo test -p avisor-sentry shebang::tests -- --nocapture
cargo test --test syscalls shebang -- --nocapture --test-threads=1
cargo test --test syscalls nested_shebangs_preserve_argument_order \
  -- --nocapture --test-threads=1
```

Manual rootfs example:

```bash
cat > ROOTFS/app/hello.py <<'PY'
#!/usr/bin/python3
print("hello from a script")
PY
chmod +x ROOTFS/app/hello.py

./target/debug/avisor run \
  --root ROOTFS \
  /app/hello.py
```

The interpreter must exist at `/usr/bin/python3` inside `ROOTFS`. A host
interpreter with the same path is intentionally irrelevant.

## Known Limitations and Divergences

- Only ELF and shebang scripts are supported; Linux `binfmt_misc` is not.
- Execute-permission and set-ID behavior uses Avisor's existing simplified
  model rather than Linux's complete credential transition rules.
- The four-redirect bound follows Linux's established recursion contract but
  is represented explicitly in Avisor rather than through Linux's internal
  binary-handler recursion state.
- `/usr/bin/env -S` is not special to the loader. It works only when the
  rootfs supplies a compatible `env`, which then performs its own splitting.

The detailed rationale is in
[`docs/design/stage-23-shebang-execution.md`](../design/stage-23-shebang-execution.md).
The implementation landed in
[commit `3cb1ea5`](https://github.com/provon/avisor/commit/3cb1ea5).
