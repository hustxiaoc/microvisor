//! Integration test for file-based trace logging (`microvisor run
//! --trace-log FILE`): once a trace file is installed, `trace!` lines land
//! in the file instead of stderr, without requiring `RUST_LOG`.
//!
//! A single test owns the process-global trace-file slot: the `OnceLock`
//! behind `set_trace_file` can be installed only once per process, so a
//! second test touching it would race this one.

use microvisor_sentry::{set_trace_file, trace};

#[test]
fn trace_lines_land_in_the_installed_file() {
    // Unique path per run so parallel or leftover runs never collide.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("microvisor-trace-test-{}-{nanos}.log", std::process::id()));

    set_trace_file(&path).expect("install trace file");

    trace!("hello file tracing");
    trace!("second line, arg = {}", 42);

    let contents = std::fs::read_to_string(&path).expect("read trace file");
    assert!(
        contents.contains("[microvisor] hello file tracing"),
        "first line missing from trace file: {contents:?}"
    );
    assert!(
        contents.contains("[microvisor] second line, arg = 42"),
        "formatted line missing from trace file: {contents:?}"
    );

    std::fs::remove_file(&path).ok();
}
