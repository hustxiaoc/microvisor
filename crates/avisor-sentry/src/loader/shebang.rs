//! Linux `#!` script recognition and `execve(2)` argument rewriting.
//!
//! Native Linux implements scripts in
//! [`fs/binfmt_script.c`](https://github.com/torvalds/linux/blob/master/fs/binfmt_script.c):
//! the kernel inspects a bounded prefix, selects the interpreter named after
//! `#!`, and replaces the script's original `argv[0]` with the interpreter,
//! one optional argument, and the script path. gVisor mirrors that policy in
//! [`pkg/sentry/fsimpl/exec`](https://github.com/google/gvisor/tree/master/pkg/sentry/fsimpl/exec).
//!
//! Avisor keeps parsing and argv rewriting here but leaves file access to the
//! caller. That split is deliberate: initial startup uses the blocking 9P
//! client before the async runtime exists, while an in-process `execve(2)`
//! awaits the async 9P client. Both paths therefore share Linux semantics
//! without letting the Sentry read a host path directly.

use avisor_abi::errno;

/// Number of leading bytes Linux makes available to binary-format handlers.
///
/// This matches `BINPRM_BUF_SIZE` from `include/uapi/linux/binfmts.h`.
pub const BINPRM_BUF_SIZE: usize = 256;

/// Maximum number of script-to-interpreter rewrites in one exec operation.
///
/// Linux bounds recursive binary-handler resolution and reports `ELOOP`.
/// Avisor uses four script redirects, matching the long-standing
/// `BINPRM_MAX_RECURSION` contract, so malformed interpreter cycles cannot
/// consume unbounded Sentry work.
pub const MAX_SCRIPT_RECURSION: usize = 4;

/// One successfully parsed Linux shebang line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Shebang {
    /// Absolute or relative interpreter path exactly as written by the script.
    pub(crate) interpreter: String,
    /// The single optional interpreter argument; internal whitespace is kept.
    pub(crate) optional_argument: Option<String>,
}

/// Result of inspecting one candidate executable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Inspection {
    /// The candidate does not start with `#!` and should be parsed as ELF.
    Elf,
    /// The candidate is a script and must redirect to this interpreter.
    Script(Shebang),
}

/// Inspect a candidate executable using Linux's bounded shebang grammar.
///
/// `bytes` is the complete file obtained through the Gofer. A non-script
/// returns [`Inspection::Elf`]. A script returns `ENOEXEC` when its
/// interpreter is empty, not valid UTF-8, or may have been truncated at the
/// 256-byte binary-parameter boundary. Linux also rejects an indeterminate
/// truncated interpreter path rather than attempting a different executable.
pub(crate) fn inspect(bytes: &[u8]) -> Result<Inspection, i32> {
    if !bytes.starts_with(b"#!") {
        return Ok(Inspection::Elf);
    }

    let prefix_len = bytes.len().min(BINPRM_BUF_SIZE);
    let prefix = &bytes[..prefix_len];
    let logical_end = prefix
        .iter()
        .position(|byte| *byte == b'\n' || *byte == 0)
        .unwrap_or(prefix_len);

    // When the bounded buffer has neither a line terminator nor whitespace
    // after the interpreter token, Linux cannot prove the path is complete.
    // Returning ENOEXEC avoids silently executing a truncated path.
    if logical_end == BINPRM_BUF_SIZE
        && bytes.len() > BINPRM_BUF_SIZE
        && !prefix[2..logical_end]
            .iter()
            .any(|byte| matches!(*byte, b' ' | b'\t'))
    {
        return Err(errno::ENOEXEC);
    }

    let mut line = &prefix[2..logical_end];
    line = trim_ascii_start(line);
    line = trim_ascii_end(line);
    if line.is_empty() {
        return Err(errno::ENOEXEC);
    }

    let interpreter_end = line
        .iter()
        .position(|byte| matches!(*byte, b' ' | b'\t'))
        .unwrap_or(line.len());
    let interpreter = std::str::from_utf8(&line[..interpreter_end])
        .map_err(|_| errno::ENOEXEC)?
        .to_string();
    if interpreter.is_empty() {
        return Err(errno::ENOEXEC);
    }

    let argument = trim_ascii_start(&line[interpreter_end..]);
    let optional_argument = if argument.is_empty() {
        None
    } else {
        Some(
            std::str::from_utf8(argument)
                .map_err(|_| errno::ENOEXEC)?
                .to_string(),
        )
    };
    Ok(Inspection::Script(Shebang {
        interpreter,
        optional_argument,
    }))
}

/// Apply Linux's script argv transformation.
///
/// Given `script arg1`, a directive `#!/bin/interpreter optional` produces
/// `["/bin/interpreter", "optional", script, "arg1"]`. The old `argv[0]`
/// is discarded even when the caller supplied a custom value, as required by
/// `execve(2)` script semantics.
pub(crate) fn rewrite_argv(
    script_path: &str,
    old_argv: Vec<String>,
    directive: &Shebang,
) -> Vec<String> {
    let mut rewritten = Vec::with_capacity(old_argv.len().saturating_add(2));
    rewritten.push(directive.interpreter.clone());
    if let Some(argument) = &directive.optional_argument {
        rewritten.push(argument.clone());
    }
    rewritten.push(script_path.to_string());
    rewritten.extend(old_argv.into_iter().skip(1));
    rewritten
}

fn trim_ascii_start(mut bytes: &[u8]) -> &[u8] {
    while matches!(bytes.first(), Some(b' ' | b'\t')) {
        bytes = &bytes[1..];
    }
    bytes
}

fn trim_ascii_end(mut bytes: &[u8]) -> &[u8] {
    while matches!(bytes.last(), Some(b' ' | b'\t' | b'\r')) {
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_optional_argument_as_one_string() {
        assert_eq!(
            inspect(b"#! /bin/interpreter  one two \t\nbody").unwrap(),
            Inspection::Script(Shebang {
                interpreter: "/bin/interpreter".into(),
                optional_argument: Some("one two".into()),
            })
        );
    }

    #[test]
    fn rewrites_argv_like_linux_binfmt_script() {
        let directive = Shebang {
            interpreter: "/bin/interpreter".into(),
            optional_argument: Some("--mode".into()),
        };
        assert_eq!(
            rewrite_argv(
                "/scripts/tool",
                vec!["custom-zero".into(), "value".into()],
                &directive,
            ),
            ["/bin/interpreter", "--mode", "/scripts/tool", "value"]
        );
    }

    #[test]
    fn rejects_a_possibly_truncated_interpreter() {
        let mut bytes = b"#!".to_vec();
        bytes.extend(std::iter::repeat_n(b'x', BINPRM_BUF_SIZE));
        assert_eq!(inspect(&bytes), Err(errno::ENOEXEC));
    }
}
