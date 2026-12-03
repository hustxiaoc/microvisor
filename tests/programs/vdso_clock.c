// Stage 18 fixture: the vDSO serves clock reads without trapping.
//
// Two assertions the Rust test relies on:
// 1. Consistency — glibc clock_gettime (vDSO path) and a direct
//    syscall(SYS_clock_gettime) (trapped path) agree within 50 ms, so a
//    program mixing both never sees time jump (shared boot epoch).
// 2. Coverage — every clock the Sentry serves works through glibc:
//    REALTIME, MONOTONIC, MONOTONIC_RAW, BOOTTIME, the COARSE variants,
//    and the CPU clocks (forwarded by the vDSO to the trapped syscall).
// Then it hammers the vDSO with 1000 MONOTONIC reads; the Rust test counts
// trapped clock_gettime lines in the trace log and expects ~none.
#define _GNU_SOURCE
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static long long ns(const struct timespec *t) {
    return t->tv_sec * 1000000000LL + t->tv_nsec;
}

int main(void) {
    struct timespec a, sys;
    struct timeval tv;

    if (clock_gettime(CLOCK_MONOTONIC, &a) != 0) return 1;
    if (syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &sys) != 0) return 2;
    long long diff = ns(&a) - ns(&sys);
    if (diff < 0) diff = -diff;
    if (diff > 50000000LL) {
        printf("FAIL: vDSO and syscall paths diverge by %lld ns\n", diff);
        return 3;
    }

    struct timespec rt, bt, raw, coarse;
    if (clock_gettime(CLOCK_REALTIME, &rt) != 0) return 4;
    if (gettimeofday(&tv, NULL) != 0) return 5;
    long long d = rt.tv_sec - tv.tv_sec;
    if (d < -1 || d > 1) return 6;
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &raw) != 0) return 7;
    if (clock_gettime(CLOCK_BOOTTIME, &bt) != 0) return 8;
    if (clock_gettime(CLOCK_MONOTONIC_COARSE, &coarse) != 0) return 9;
    if (clock_gettime(CLOCK_REALTIME_COARSE, &coarse) != 0) return 10;
    if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &coarse) != 0) return 11;
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &coarse) != 0) return 12;
    if (time(NULL) < 1700000000L) return 13;

    // The trap-count workload: 1000 reads that must NOT reach the Sentry.
    for (int i = 0; i < 1000; i++) {
        if (clock_gettime(CLOCK_MONOTONIC, &a) != 0) return 14;
    }
    printf("vdso ok\n");
    return 0;
}
