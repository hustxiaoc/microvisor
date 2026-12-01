//! Per-syscall integration tests (Stage 1).
//!
//! Each test builds a static fixture from `tests/programs/`, runs it under
//! `microvisor run`, and asserts on output and exit status — the same binary
//! is also run natively where useful, so we compare against real Linux
//! behavior rather than against our own assumptions (`AGENTS.md` rule 4).
//!
//! Fixtures are compiled with `cc -static`; if no C compiler is available
//! the tests skip themselves (CI/dev boxes for this project are expected to
//! have one — the skip exists so `cargo test` stays usable elsewhere).

use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Where fixture binaries are built: a per-test-process temp directory.
fn fixture_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("microvisor-tests-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create fixture dir");
    dir
}

/// Compile `tests/programs/<name>.c` to a static binary, returning its path.
/// Returns `None` (test skips) when no C compiler exists.
///
/// Each call compiles to a unique output path: tests run in parallel, and
/// two `cc` invocations writing the same file (or one test exec'ing a binary
/// another is rewriting) fails nondeterministically.
fn build_fixture(name: &str) -> Option<PathBuf> {
    if Command::new("cc")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_err()
    {
        eprintln!("SKIP: no `cc` available to build fixture {name}");
        return None;
    }
    static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let unique = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let src = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/programs")
        .join(format!("{name}.c"));
    let out = fixture_dir().join(format!("{name}-{unique}"));
    let status = Command::new("cc")
        .args(["-static", "-O2", "-o"])
        .arg(&out)
        .arg(&src)
        .status()
        .expect("run cc");
    assert!(status.success(), "cc failed for {name}");
    Some(out)
}

/// Run `microvisor run <binary>` with a timeout; returns (stdout, exit code).
fn run_in_sandbox(binary: &Path) -> (String, i32) {
    let microvisor = env!("CARGO_BIN_EXE_microvisor");
    let mut child = Command::new(microvisor)
        .arg("run")
        .arg(binary)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn microvisor");

    // Wait with a deadline: a sandbox bug must fail the test, not hang it.
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match child.try_wait().expect("try_wait") {
            Some(status) => {
                let out = child.wait_with_output().expect("collect output");
                let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
                if !status.success() && status.code().is_none() {
                    eprintln!("sandbox killed by signal; stderr follows");
                }
                eprintln!("--- sandbox stderr ---\n{}", String::from_utf8_lossy(&out.stderr));
                return (stdout, status.code().unwrap_or(-1));
            }
            None if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            None => {
                let _ = child.kill();
                panic!("sandbox timed out");
            }
        }
    }
}

/// Run a binary natively (the ground truth for comparison).
fn run_natively(binary: &Path) -> (String, i32) {
    let out = Command::new(binary).output().expect("run native");
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        out.status.code().unwrap_or(-1),
    )
}

/// Stage 1 milestone: a static "hello world" prints and exits with the right
/// code — matching native execution exactly.
#[test]
fn hello_world_prints_and_exits() {
    let Some(bin) = build_fixture("hello") else { return };

    let (native_out, native_code) = run_natively(&bin);
    let (sandbox_out, sandbox_code) = run_in_sandbox(&bin);

    assert_eq!(sandbox_out, native_out, "stdout must match native execution");
    assert_eq!(sandbox_code, native_code, "exit code must match native execution");
    assert_eq!(sandbox_out, "hello from sandbox\n");
    assert_eq!(sandbox_code, 42);
}

/// The toy allocator: brk growth, mmap/munmap/realloc, all writable.
#[test]
fn memory_syscalls_use_the_toy_allocator() {
    let Some(bin) = build_fixture("mem") else { return };

    let (sandbox_out, sandbox_code) = run_in_sandbox(&bin);

    assert_eq!(sandbox_out, "mem ok\n");
    assert_eq!(sandbox_code, 0);
}

/// Exit-code propagation without any output at all: the Stage 0 `run`
/// behavior, still intact through the Stage 1 rewrite.
#[test]
fn exit_code_propagates() {
    let Some(bin) = build_fixture("hello") else { return };
    let (_out, code) = run_in_sandbox(&bin);
    assert_eq!(code, 42);
}

/// A malformed binary must be rejected by the loader, not crash the sentry.
#[test]
fn loader_rejects_garbage() -> io::Result<()> {
    let bogus = fixture_dir().join("not-an-elf");
    std::fs::write(&bogus, b"definitely not an elf")?;
    let microvisor = env!("CARGO_BIN_EXE_microvisor");
    let out = Command::new(microvisor).arg("run").arg(&bogus).output()?;
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("error"), "expected an error, got: {stderr}");
    Ok(())
}
