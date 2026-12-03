// Avisor's vDSO (Stage 18): clock reads without syscalls.
//
// Compiled by build.rs into a tiny ET_DYN loaded by the Sentry's loader,
// which publishes it via AT_SYSINFO_EHDR — glibc then resolves
// __vdso_clock_gettime and friends instead of issuing syscalls, exactly
// like the kernel's own vDSO (see `man 7 vdso`). The Sentry patches the
// `avisor_vvar` page at plan time with a TSC calibration; the functions
// below interpolate from it with a seqlock, mirroring the kernel's
// vvar/vsyscall design (kernel: `arch/x86/entry/vdso/vclock_gettime.c`).
//
// Clock policy (must match the trapped path in `crate::time` — a program
// mixing vDSO and syscall reads must never see time go backwards):
// - CLOCK_REALTIME (+COARSE): host wall clock.
// - CLOCK_MONOTONIC (+COARSE): sandbox uptime (host monotonic rebased to
//   the sandbox boot instant).
// - everything else returns -ENOSYS, which glibc answers by falling back
//   to the real syscall — the Sentry's trapped handler takes it from there.
//
// Freestanding constraints: no libc, no stack protector, no 128-bit
// division (128-bit MULTIPLY is native on x86_64; only division would need
// libgcc). Build flags live in build.rs.

#define CLOCK_REALTIME 0
#define CLOCK_MONOTONIC 1
#define CLOCK_MONOTONIC_RAW 4
#define CLOCK_REALTIME_COARSE 5
#define CLOCK_MONOTONIC_COARSE 6
#define CLOCK_BOOTTIME 7
#define ENOSYS 38

struct timespec64 {
    long long tv_sec;
    long long tv_nsec;
};

struct timeval64 {
    long long tv_sec;
    long long tv_usec;
};

struct timezone32 {
    int tz_minuteswest;
    int tz_dsttime;
};

// The calibration page. The Sentry locates this struct by scanning the
// vDSO's writable PT_LOAD for the magic value, then rewrites every field
// except the magic at plan time (spawn and each exec).
struct avisor_vvar {
    unsigned long long magic; // 'AVISORVD'
    // Seqlock: readers retry while it changes. Written once per plan before
    // the guest can observe the page, but the protocol future-proofs
    // periodic recalibration.
    volatile unsigned long long seq;
    // Nanoseconds = cycles * mult >> 32 (the kernel's mult/shift scheme).
    unsigned long long mult;
    unsigned long long tsc_epoch;
    long long wall_sec;
    long long wall_nsec;
    long long mono_sec;
    long long mono_nsec;
    // RAW and BOOTTIME get their own epochs (like the trapped path's
    // Clocks): glibc 2.36+ treats ANY nonzero vDSO return as a hard error
    // — there is no ENOSYS fallback — so every clock the Sentry serves
    // must be served here too.
    long long raw_sec;
    long long raw_nsec;
    long long boot_sec;
    long long boot_nsec;
};

struct avisor_vvar avisor_vvar = { .magic = 0x415649534F525644ULL };

static inline unsigned long long rdtsc(void) {
    unsigned lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((unsigned long long)hi << 32) | lo;
}

// Forward an unserved clock to the real syscall — which the Sentry traps
// and answers, exactly as if glibc had issued it. glibc 2.36+ treats ANY
// nonzero vDSO return as a hard error (no ENOSYS fallback), so clocks we
// cannot interpolate (CPU clocks, alarm clocks) must produce the Sentry's
// answer, not a refusal.
#define __NR_clock_gettime 228
static long forward_clock_gettime(int clk, struct timespec64 *ts) {
    long ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"((long)__NR_clock_gettime), "D"((long)clk), "S"(ts)
                     : "rcx", "r11", "memory");
    return ret;
}

enum clock_sel { SEL_WALL, SEL_MONO, SEL_RAW, SEL_BOOT };

// Read one interpolated clock under the seqlock; `sel` picks the epoch
// family (all share the one TSC delta, like the kernel's vvar).
static void read_clock(int sel, long long *sec, long long *nsec) {
    unsigned long long delta_ns;
    unsigned long long s0, s1;
    do {
        s0 = avisor_vvar.seq;
        unsigned long long delta = rdtsc() - avisor_vvar.tsc_epoch;
        delta_ns = (unsigned long long)(((unsigned __int128)delta * avisor_vvar.mult) >> 32);
        switch (sel) {
        case SEL_MONO:
            *sec = avisor_vvar.mono_sec;
            *nsec = avisor_vvar.mono_nsec;
            break;
        case SEL_RAW:
            *sec = avisor_vvar.raw_sec;
            *nsec = avisor_vvar.raw_nsec;
            break;
        case SEL_BOOT:
            *sec = avisor_vvar.boot_sec;
            *nsec = avisor_vvar.boot_nsec;
            break;
        default:
            *sec = avisor_vvar.wall_sec;
            *nsec = avisor_vvar.wall_nsec;
            break;
        }
        s1 = avisor_vvar.seq;
    } while (s0 != s1);
    *sec += (long long)(delta_ns / 1000000000ULL);
    *nsec += (long long)(delta_ns % 1000000000ULL);
    if (*nsec >= 1000000000LL) {
        *sec += 1;
        *nsec -= 1000000000LL;
    }
}

int __vdso_clock_gettime(int clk, struct timespec64 *ts) {
    switch (clk) {
    case CLOCK_REALTIME:
    case CLOCK_REALTIME_COARSE:
        read_clock(SEL_WALL, &ts->tv_sec, &ts->tv_nsec);
        return 0;
    case CLOCK_MONOTONIC:
    case CLOCK_MONOTONIC_COARSE:
        read_clock(SEL_MONO, &ts->tv_sec, &ts->tv_nsec);
        return 0;
    case CLOCK_MONOTONIC_RAW:
        read_clock(SEL_RAW, &ts->tv_sec, &ts->tv_nsec);
        return 0;
    case CLOCK_BOOTTIME:
        read_clock(SEL_BOOT, &ts->tv_sec, &ts->tv_nsec);
        return 0;
    default:
        // CPU clocks (2, 3), alarm clocks (8, 9), TAI: forward to the
        // trapped syscall so the Sentry's exact semantics apply.
        return (int)forward_clock_gettime(clk, ts);
    }
}

int __vdso_gettimeofday(struct timeval64 *tv, struct timezone32 *tz) {
    if (tv) {
        long long nsec;
        read_clock(SEL_WALL, &tv->tv_sec, &nsec);
        tv->tv_usec = nsec / 1000;
    }
    if (tz) {
        tz->tz_minuteswest = 0;
        tz->tz_dsttime = 0;
    }
    return 0;
}

long __vdso_time(long *t) {
    long long sec, nsec;
    read_clock(SEL_WALL, &sec, &nsec);
    if (t) {
        *t = sec;
    }
    return sec;
}

int __vdso_getcpu(unsigned *cpu, unsigned *node, void *cache) {
    // The sandbox presents a single virtual CPU (same as sys_getcpu).
    if (cpu) {
        *cpu = 0;
    }
    if (node) {
        *node = 0;
    }
    (void)cache;
    return 0;
}
