//! Build script (Stage 18): compile the vDSO with the system C compiler.
//!
//! The vDSO must be a real ET_DYN that glibc's ELF parser accepts, so it is
//! built from C rather than hand-assembled. `cc` is a soft dependency: when
//! it is missing (or the compile fails), an EMPTY blob is written instead
//! and the loader skips the vDSO entirely — clock reads keep trapping into
//! the Sentry, exactly the pre-Stage-18 behavior. The integration tests
//! detect the empty blob and skip their vDSO assertions the same way the
//! fixture tests skip when `cc` is absent.

use std::env;
use std::path::Path;
use std::process::Command;

fn main() {
    let out_dir = env::var("OUT_DIR").expect("OUT_DIR");
    let dst = Path::new(&out_dir).join("avisor_vdso.so");
    let src = "vdso/avisor_vdso.c";
    let map = "vdso/avisor_vdso.map";
    println!("cargo:rerun-if-changed={src}");
    println!("cargo:rerun-if-changed={map}");

    let cc = env::var("CC").unwrap_or_else(|_| "cc".to_string());
    // Diagnostic override: AVISOR_VDSO_BLOB=<path> embeds a prebuilt image
    // (e.g. the kernel's own vDSO, extracted from /proc/self/mem) instead
    // of compiling ours — used to bisect glibc-acceptance questions.
    let compiled = match env::var("AVISOR_VDSO_BLOB") {
        Ok(blob) => std::fs::copy(&blob, &dst).is_ok(),
        Err(_) => Command::new(&cc)
            .args([
                "-shared",
                "-fPIC",
                "-nostdlib",
                "-ffreestanding",
                "-fno-stack-protector",
                "-O2",
                "-Wall",
                "-Werror",
            ])
            // glibc's setup_vdso creates the link map under this exact name
            // and looks the symbols up scoped to it; the kernel's vDSO
            // carries the same SONAME.
            .arg("-Wl,-soname,linux-vdso.so.1")
            // glibc's setup_vdso computes the load bias as
            // `if (!l_addr) l_addr = ph->p_vaddr` over the PT_LOADs — a
            // first segment at vaddr 0 is FALSY and the second segment's
            // vaddr wins, skewing every symbol by a page (the kernel vDSO
            // survives only because it has a single PT_LOAD). A nonzero
            // text-segment base sidesteps the heuristic entirely.
            .arg("-Wl,-Ttext-segment=0x1000")
            .arg(format!("-Wl,--version-script={map}"))
            .arg("-o")
            .arg(&dst)
            .arg(src)
            .status()
            .map(|s| s.success())
            .unwrap_or(false),
    };
    if !compiled {
        std::fs::write(&dst, b"").expect("write empty vDSO blob");
        println!("cargo:warning=vDSO not built (no working cc); clock reads will trap into the Sentry");
    }
}
