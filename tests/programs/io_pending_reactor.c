// Stage 14 fixture: poll-family I/O waits do not exhaust syscall workers.
//
// Sixteen threads wait on distinct virtual pipes, distributed across poll(2),
// epoll_wait(2), select(2), and pselect6(2). This exceeds Microvisor's maximum
// eight syscall workers. Once every thread is entering its wait, the main
// thread performs a trapped clock_gettime(2); it must complete well before
// the one-second I/O deadlines. The main thread then writes one byte to every
// pipe and verifies that all pending waits resume with readable data.

#define _GNU_SOURCE
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

enum {
    WAITER_COUNT = 16,
    WAIT_TIMEOUT_MS = 1000,
    MAX_UNRELATED_DELAY_MS = 300,
};

struct waiter {
    int index;
    int read_fd;
};

static atomic_int ready;
static atomic_int start;
static atomic_int entering_wait;

static long long elapsed_ms(struct timespec start_time, struct timespec end_time) {
    long long seconds = end_time.tv_sec - start_time.tv_sec;
    long long nanoseconds = end_time.tv_nsec - start_time.tv_nsec;
    return seconds * 1000 + nanoseconds / 1000000;
}

static int trapped_clock_gettime(struct timespec *value) {
    return (int)syscall(SYS_clock_gettime, CLOCK_MONOTONIC, value);
}

static int wait_with_poll(int fd) {
    struct pollfd descriptor = {
        .fd = fd,
        .events = POLLIN,
    };
    int result = poll(&descriptor, 1, WAIT_TIMEOUT_MS);
    return result == 1 && (descriptor.revents & POLLIN) != 0 ? 0 : 1;
}

static int wait_with_epoll(int fd) {
    int epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (epoll_fd < 0) return 1;
    struct epoll_event interest = {
        .events = EPOLLIN,
        .data.u64 = (uint64_t)fd,
    };
    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, fd, &interest) != 0) {
        close(epoll_fd);
        return 1;
    }
    struct epoll_event event = {0};
    int result = epoll_wait(epoll_fd, &event, 1, WAIT_TIMEOUT_MS);
    close(epoll_fd);
    return result == 1 && (event.events & EPOLLIN) != 0 &&
                   event.data.u64 == (uint64_t)fd
               ? 0
               : 1;
}

static int wait_with_select(int fd) {
    fd_set readfds;
    FD_ZERO(&readfds);
    FD_SET(fd, &readfds);
    struct timeval timeout = {
        .tv_sec = WAIT_TIMEOUT_MS / 1000,
        .tv_usec = (WAIT_TIMEOUT_MS % 1000) * 1000,
    };
    // Use the raw syscall because modern glibc may implement select through
    // pselect6, which would leave Microvisor's SYS_select dispatch untested.
    int result = (int)syscall(SYS_select, fd + 1, &readfds, NULL, NULL, &timeout);
    return result == 1 && FD_ISSET(fd, &readfds) ? 0 : 1;
}

static int wait_with_pselect(int fd) {
    fd_set readfds;
    FD_ZERO(&readfds);
    FD_SET(fd, &readfds);
    struct timespec timeout = {
        .tv_sec = WAIT_TIMEOUT_MS / 1000,
        .tv_nsec = (WAIT_TIMEOUT_MS % 1000) * 1000 * 1000,
    };
    int result = pselect(fd + 1, &readfds, NULL, NULL, &timeout, NULL);
    return result == 1 && FD_ISSET(fd, &readfds) ? 0 : 1;
}

static void *waiter_main(void *argument) {
    struct waiter *waiter = argument;
    atomic_fetch_add_explicit(&ready, 1, memory_order_release);
    while (!atomic_load_explicit(&start, memory_order_acquire)) {
    }
    atomic_fetch_add_explicit(&entering_wait, 1, memory_order_release);
    int failed = 0;
    switch (waiter->index % 4) {
        case 0:
            failed = wait_with_poll(waiter->read_fd);
            break;
        case 1:
            failed = wait_with_epoll(waiter->read_fd);
            break;
        case 2:
            failed = wait_with_select(waiter->read_fd);
            break;
        default:
            failed = wait_with_pselect(waiter->read_fd);
            break;
    }
    if (failed) return (void *)1;
    char byte = 0;
    if (read(waiter->read_fd, &byte, 1) != 1 || byte != 'x') return (void *)1;
    return NULL;
}

int main(void) {
    int pipes[WAITER_COUNT][2];
    struct waiter waiters[WAITER_COUNT];
    pthread_t threads[WAITER_COUNT];
    for (int index = 0; index < WAITER_COUNT; index++) {
        if (pipe(pipes[index]) != 0) return 1;
        waiters[index] = (struct waiter){
            .index = index,
            .read_fd = pipes[index][0],
        };
        if (pthread_create(&threads[index], NULL, waiter_main, &waiters[index]) != 0) return 2;
    }
    while (atomic_load_explicit(&ready, memory_order_acquire) != WAITER_COUNT) {
    }

    struct timespec before;
    if (trapped_clock_gettime(&before) != 0) return 3;
    atomic_store_explicit(&start, 1, memory_order_release);
    while (atomic_load_explicit(&entering_wait, memory_order_acquire) != WAITER_COUNT) {
    }

    struct timespec after;
    if (trapped_clock_gettime(&after) != 0) return 4;
    if (elapsed_ms(before, after) >= MAX_UNRELATED_DELAY_MS) return 5;

    for (int index = 0; index < WAITER_COUNT; index++) {
        if (write(pipes[index][1], "x", 1) != 1) return 6;
    }
    for (int index = 0; index < WAITER_COUNT; index++) {
        void *result = NULL;
        if (pthread_join(threads[index], &result) != 0 || result != NULL) return 7;
        close(pipes[index][0]);
        close(pipes[index][1]);
    }

    // Both APIs destructively replace input sets with ready descriptors.
    // An immediate timeout on an empty pipe must therefore clear the bit.
    int timeout_pipe[2];
    if (pipe(timeout_pipe) != 0) return 8;
    fd_set readfds;
    FD_ZERO(&readfds);
    FD_SET(timeout_pipe[0], &readfds);
    struct timeval timeval_zero = {0};
    if (syscall(SYS_select, timeout_pipe[0] + 1, &readfds, NULL, NULL, &timeval_zero) != 0 ||
        FD_ISSET(timeout_pipe[0], &readfds)) {
        return 9;
    }
    FD_ZERO(&readfds);
    FD_SET(timeout_pipe[0], &readfds);
    struct timespec timespec_zero = {0};
    if (pselect(timeout_pipe[0] + 1, &readfds, NULL, NULL, &timespec_zero, NULL) != 0 ||
        FD_ISSET(timeout_pipe[0], &readfds)) {
        return 10;
    }
    close(timeout_pipe[0]);
    close(timeout_pipe[1]);

    puts("io reactor ok");
    return 0;
}
