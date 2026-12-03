// Stage 5 fixture: virtual clocks and randomness.
//
// Checks the observable contracts of the Sentry-served clocks:
//  - CLOCK_MONOTONIC and CLOCK_MONOTONIC_RAW are monotonic and rebased to
//    sandbox uptime (small), while RAW remains a distinct Linux clock;
//  - CLOCK_REALTIME is a plausible wall clock;
//  - clock_getres reports a positive resolution;
//  - nanosleep actually waits (measured on the monotonic clock);
//  - getrandom fills buffers and two draws differ;
//  - CPU clocks resolve without error.
// Exit code 0 + the two "ok" lines means every check passed; any failure
// returns a distinct nonzero code (see the harness output).
//
// Note: run natively this fixture exits 4 by design — the host's
// CLOCK_MONOTONIC is not rebased to process start, so the uptime check is
// sandbox-specific (a deliberate divergence, see docs/syscalls.md).

#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <sys/random.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static long long mono_ms(struct timespec ts) {
    return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}

int main(void) {
    struct timespec a, b, res;

    if (clock_gettime(CLOCK_MONOTONIC, &a) != 0) return 1;
    if (clock_gettime(CLOCK_MONOTONIC, &b) != 0) return 2;
    if (b.tv_sec < a.tv_sec || (b.tv_sec == a.tv_sec && b.tv_nsec < a.tv_nsec))
        return 3; // must be monotonic
    // Rebased to sandbox uptime: seconds since spawn must be tiny, never
    // the host's (months-long) monotonic counter.
    if (a.tv_sec < 0 || a.tv_sec > 600) return 4;

    if (clock_gettime(CLOCK_REALTIME, &b) != 0) return 5;
    if (b.tv_sec < 1700000000LL) return 6; // wall clock predates 2023

    if (clock_getres(CLOCK_MONOTONIC, &res) != 0) return 7;
    if (res.tv_sec == 0 && res.tv_nsec <= 0) return 8;
    if (res.tv_sec < 0) return 8;
    if (clock_getres(CLOCK_REALTIME, NULL) != 0) return 9;

    struct timespec raw_a, raw_b;
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &raw_a) != 0) return 23;
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &raw_b) != 0) return 24;
    if (raw_b.tv_sec < raw_a.tv_sec ||
        (raw_b.tv_sec == raw_a.tv_sec && raw_b.tv_nsec < raw_a.tv_nsec))
        return 25;
    if (raw_a.tv_sec < 0 || raw_a.tv_sec > 600) return 26;
    if (clock_getres(CLOCK_MONOTONIC_RAW, &res) != 0) return 27;
    if (res.tv_sec == 0 && res.tv_nsec <= 0) return 28;

    struct timespec req = {0, 30 * 1000 * 1000}; // 30ms
    if (clock_gettime(CLOCK_MONOTONIC, &a) != 0) return 10;
    if (nanosleep(&req, NULL) != 0) return 11;
    if (clock_gettime(CLOCK_MONOTONIC, &b) != 0) return 12;
    if (mono_ms(b) - mono_ms(a) < 25) return 13; // slept at least ~30ms

    unsigned char r1[32], r2[32];
    if (getrandom(r1, sizeof r1, 0) != (ssize_t)sizeof r1) return 14;
    if (getrandom(r2, sizeof r2, 0) != (ssize_t)sizeof r2) return 15;
    if (memcmp(r1, r2, sizeof r1) == 0) return 16;
    if (getrandom(r1, 0, 0) != 0) return 17;

    struct timeval tv;
    if (gettimeofday(&tv, NULL) != 0) return 18;
    if (tv.tv_sec < 1700000000LL) return 19;
    if (time(NULL) < 1700000000LL) return 20;

    // Raw nanosleep (nr 35): glibc's nanosleep issues it directly, and a
    // mistranscribed constant once left it ENOSYS (busybox sleep returned
    // instantly). Pin the number and the behavior.
    struct timespec sreq = {0, 50 * 1000 * 1000}, before, after;
    if (syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &before) != 0) return 29;
    if (syscall(SYS_nanosleep, &sreq, NULL) != 0) return 30;
    if (syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &after) != 0) return 31;
    long long elapsed_ms = (after.tv_sec - before.tv_sec) * 1000LL
        + (after.tv_nsec - before.tv_nsec) / 1000000LL;
    if (elapsed_ms < 45) return 32;

    struct timespec cpu;
    if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cpu) != 0) return 21;
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &cpu) != 0) return 22;

    puts("time ok");
    puts("rng ok");
    return 0;
}
