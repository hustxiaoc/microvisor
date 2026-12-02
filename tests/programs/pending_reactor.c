// Stage 12 fixture: pending sleeps do not exhaust the syscall worker pool.
//
// Native Linux parks each sleeper on an hrtimer. Microvisor's old Stage 5
// implementation instead kept one Sentry worker occupied per sleep, so eight
// concurrent sleepers could prevent every unrelated trapped syscall from
// being dispatched. This fixture starts more sleepers than the Sentry's
// maximum worker count, waits until they are all about to enter nanosleep,
// and then performs clock_gettime while their 700 ms deadlines are pending.
//
// Exit code 0 plus "reactor ok" means the unrelated syscall completed in less
// than 300 ms. The generous threshold avoids scheduler noise while remaining
// well below the sleeper deadline that exposed the old starvation behavior.

#define _GNU_SOURCE
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

enum {
    SLEEPER_COUNT = 16,
    SLEEP_NS = 700 * 1000 * 1000,
    MAX_UNRELATED_DELAY_MS = 300,
};

static atomic_int ready;
static atomic_int start;
static atomic_int entering_sleep;

static long long elapsed_ms(struct timespec start_time, struct timespec end_time) {
    long long seconds = end_time.tv_sec - start_time.tv_sec;
    long long nanoseconds = end_time.tv_nsec - start_time.tv_nsec;
    return seconds * 1000 + nanoseconds / 1000000;
}

static int trapped_clock_gettime(struct timespec *value) {
    // Use the syscall instruction instead of the native vDSO so strace can
    // show the same kernel boundary that Microvisor intercepts.
    return (int)syscall(SYS_clock_gettime, CLOCK_MONOTONIC, value);
}

static void *sleeper(void *unused) {
    (void)unused;
    atomic_fetch_add_explicit(&ready, 1, memory_order_release);
    while (!atomic_load_explicit(&start, memory_order_acquire)) {
        // Deliberately stay in userspace until every thread is ready. Calling
        // sched_yield here would itself create a trapped syscall.
    }
    atomic_fetch_add_explicit(&entering_sleep, 1, memory_order_release);
    struct timespec request = { .tv_sec = 0, .tv_nsec = SLEEP_NS };
    if (nanosleep(&request, NULL) != 0) return (void *)1;
    return NULL;
}

int main(void) {
    pthread_t threads[SLEEPER_COUNT];
    for (int index = 0; index < SLEEPER_COUNT; index++) {
        if (pthread_create(&threads[index], NULL, sleeper, NULL) != 0) return 1;
    }
    while (atomic_load_explicit(&ready, memory_order_acquire) != SLEEPER_COUNT) {
    }

    struct timespec before;
    if (trapped_clock_gettime(&before) != 0) return 2;
    atomic_store_explicit(&start, 1, memory_order_release);
    while (atomic_load_explicit(&entering_sleep, memory_order_acquire) != SLEEPER_COUNT) {
    }

    struct timespec after;
    if (trapped_clock_gettime(&after) != 0) return 3;
    if (elapsed_ms(before, after) >= MAX_UNRELATED_DELAY_MS) return 4;

    for (int index = 0; index < SLEEPER_COUNT; index++) {
        void *result = NULL;
        if (pthread_join(threads[index], &result) != 0 || result != NULL) return 5;
    }
    puts("reactor ok");
    return 0;
}
