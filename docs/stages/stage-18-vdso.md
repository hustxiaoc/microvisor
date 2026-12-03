# Stage 18 — The vDSO: Clock Reads Without Traps

> Implementation: [commit `COMMIT_HASH`](https://github.com/provon/avisor/commit/COMMIT_HASH)

Stage 18 gives the sandbox its own vDSO. glibc's `clock_gettime`,
`gettimeofday`, `time`, and `getcpu` now execute entirely in guest user
space — no seccomp notification, no Sentry round trip. An idle
`redis-server` in the container went from hundreds of trapped time reads
per second to **0.00 s of CPU over a 10-second idle window**.

## Concepts Learned

### How the kernel's vDSO works

The kernel maps a small ET_DYN (the "vdso") into every process and
publishes it via `AT_SYSINFO_EHDR` in the auxv. glibc resolves
`__vdso_clock_gettime` & co. from it at startup (with the `LINUX_2.6`
symbol version). The functions read a kernel-maintained **vvar** page —
a seqlock plus a TSC calibration (`mult`/`shift`, epoch timestamps) — and
interpolate the current time with `rdtsc`, costing a few nanoseconds
instead of a context switch (`man 7 vdso`,
`arch/x86/entry/vdso/vclock_gettime.c`).

### Why Avisor needs its own

The sandbox child is forked and hand-loaded; its auxv carried no
`AT_SYSINFO_EHDR`, so every glibc clock read was a real syscall — and the
trap-all filter turned each into a Sentry round trip. Redis's event loop
reads the clock hundreds of times per second: the trace showed ~9,000
trapped time calls in 43 idle seconds.

### The consistency requirement

Avisor's trapped path rebases CLOCK_MONOTONIC (and RAW, and BOOTTIME) to
sandbox boot. A vDSO answering from different epochs would let a program
mixing both paths see time go backwards. The fix is one shared anchor:
`time::boot_monotonic()` (and `_raw`/`_boottime` siblings) are
`OnceLock`s read by BOTH the trapped `Clocks` and every vDSO plan, so the
two paths derive from the same instants.

### glibc's acceptance criteria (learned the hard way)

Getting glibc to actually *use* a hand-built vDSO required matching
undocumented expectations, each found by differential debugging
(`LD_DEBUG=all`, `LD_SHOW_AUXV=1`, `dl_iterate_phdr`, and reading
`elf/setup-vdso.h` / `dl-parse_auxv.h` from the 2.36 sources):

1. **Symbol versions**: glibc looks up `__vdso_*@LINUX_2.6`; unversioned
   exports are invisible. Fixed with a linker version script.
2. **SONAME `linux-vdso.so.1`**: the link map is created under that name.
3. **The falsy-zero load-bias bug**: `setup_vdso` computes the bias as
   `if (!l_addr) l_addr = ph->p_vaddr` over the PT_LOADs — a first
   segment at vaddr 0 is *falsy*, so the second segment's vaddr wins and
   every symbol resolves one page low (the kernel vDSO survives only
   because it has a single PT_LOAD). Fixed by linking with
   `-Ttext-segment=0x1000` and pointing `AT_SYSINFO_EHDR` at the first
   segment's mapped address rather than the bias.
4. **No ENOSYS fallback**: glibc ≥ 2.36's `clock_gettime` treats ANY
   nonzero vDSO return as a hard error — there is no fall-back-to-syscall
   path. So the vDSO must serve every clock glibc may ask about. Ours
   serves REALTIME/MONOTONIC/RAW/BOOTTIME + COARSE from the TSC, and
   **forwards the rest (CPU clocks, alarm clocks) to the real syscall
   with an inline `syscall` instruction** — which the Sentry traps and
   answers, keeping semantics identical to the trapped path by
   construction.

## What Was Built

- **`crates/avisor-sentry/vdso/avisor_vdso.c` + `.map`** — the vDSO:
  four `__vdso_*` functions, the seqlock'd `avisor_vvar` calibration page
  (magic-tagged so the Sentry can find it), TSC interpolation with the
  kernel's `mult>>32` scheme (128-bit multiply, no libgcc), and the
  inline-syscall forwarder for unserved clocks.
- **`crates/avisor-sentry/build.rs`** — compiles the blob with the system
  `cc`; when no compiler exists it writes an EMPTY blob and everything
  degrades to the pre-Stage-18 trapped behavior (the loader skips an
  empty blob; tests skip likewise). `AVISOR_VDSO_BLOB=<path>` overrides
  the blob for diagnostics.
- **`crates/avisor-sentry/src/vdso.rs`** — the embedded blob, one-time
  TSC frequency calibration (~25 ms `rdtsc`-vs-MONOTONIC measurement,
  cached for the process), and `patch_vvar` (writes seq/mult/epoch
  fields into the planned image's writable segment).
- **Loader** — `plan()` gains `attach_vdso`: the vDSO's segments join the
  plan's image spans (so spawn AND the exec trampoline map it with no
  special casing), the vvar template is patched per plan, and
  `AT_SYSINFO_EHDR` points at the ELF header's mapped address.
- **`time.rs`** — `boot_monotonic{,_raw}()` / `boot_boottime()` shared
  epochs; `CLOCK_{REALTIME,MONOTONIC}_COARSE` now served (at full
  resolution — documented divergence) so the trapped path matches the
  vDSO.

## Run and Verify

```bash
cargo test --test syscalls stage18
# or watch it absorb reads:
cc -O2 -o /tmp/probe tests/programs/vdso_clock.c
./target/debug/avisor run --trace-log /tmp/t.trace /tmp/probe
grep -c 'syscall clock_gettime' /tmp/t.trace   # -> 1 (the fixture's one deliberate syscall)
```

## Known Limitations and Divergences

- **TSC drift**: the frequency is calibrated once (~25 ms sample); the
  kernel recalibrates continuously. Interpolation error is ppm-scale —
  irrelevant next to the 50 ms consistency window, but a long-running
  sandbox's vDSO clock can drift milliseconds from the trapped clock.
- **Coarse clocks are served at full resolution** (the kernel trades
  accuracy for speed; both our paths are already cheap).
- **CLOCK_TAI is not served** (the trapped path never supported it).
- **CPU-clock reads still trap** — the vDSO forwards them, by design:
  they need `/proc`, which only the Sentry can consult.
- **No vvar recalibration daemon**: the seqlock protocol is implemented
  but only one write ever happens per plan.
