// Stage 14 fixture: blocking eventfd, timerfd, and signalfd I/O does not
// exhaust syscall workers.
//
// Four empty eventfd reads, four full-counter eventfd writes, four disarmed
// timerfd reads, and four signalfd reads wait concurrently. The sixteen waits
// exceed Microvisor's maximum eight syscall workers. The main thread proves
// an unrelated trapped clock_gettime(2) can run, then releases each wait
// through the descriptor's native readiness mechanism.

#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/signalfd.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

enum {
    GROUP_SIZE = 4,
    WAITER_COUNT = GROUP_SIZE * 4,
    MAX_UNRELATED_DELAY_MS = 2000,
};

enum wait_kind {
    EVENT_READ,
    EVENT_WRITE,
    TIMER_READ,
    SIGNAL_READ,
};

struct waiter {
    enum wait_kind kind;
    int fd;
    int signo;
    int vectored;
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

static ssize_t read_record(const struct waiter *waiter, void *record, size_t length) {
    if (!waiter->vectored) return read(waiter->fd, record, length);
    size_t first_length = waiter->kind == EVENT_READ ? length / 3 : length;
    struct iovec iovecs[2] = {
        {.iov_base = record, .iov_len = first_length},
        {.iov_base = (char *)record + first_length, .iov_len = length - first_length},
    };
    return readv(waiter->fd, iovecs, 2);
}

static ssize_t write_record(const struct waiter *waiter, const void *record, size_t length) {
    if (!waiter->vectored) return write(waiter->fd, record, length);
    struct iovec iovecs[3] = {
        {.iov_base = (void *)record, .iov_len = 3},
        {.iov_base = (char *)record + 3, .iov_len = 2},
        {.iov_base = (char *)record + 5, .iov_len = length - 5},
    };
    return writev(waiter->fd, iovecs, 3);
}

static void *waiter_main(void *argument) {
    struct waiter *waiter = argument;
    atomic_fetch_add_explicit(&ready, 1, memory_order_release);
    while (!atomic_load_explicit(&start, memory_order_acquire)) {
    }
    atomic_fetch_add_explicit(&entering_wait, 1, memory_order_release);

    uint64_t value = 1;
    switch (waiter->kind) {
        case EVENT_READ:
            return read_record(waiter, &value, sizeof(value)) == (ssize_t)sizeof(value) &&
                           value == 7
                       ? NULL
                       : (void *)1;
        case EVENT_WRITE:
            return write_record(waiter, &value, sizeof(value)) == (ssize_t)sizeof(value)
                       ? NULL
                       : (void *)1;
        case TIMER_READ:
            return read_record(waiter, &value, sizeof(value)) == (ssize_t)sizeof(value) &&
                           value >= 1
                       ? NULL
                       : (void *)1;
        case SIGNAL_READ: {
            struct signalfd_siginfo info;
            memset(&info, 0, sizeof(info));
            return read_record(waiter, &info, sizeof(info)) == (ssize_t)sizeof(info) &&
                           info.ssi_signo == (uint32_t)waiter->signo
                       ? NULL
                       : (void *)1;
        }
    }
    return (void *)1;
}

static int check_nonblocking_semantics(void) {
    uint64_t value = 1;
    int event_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (event_fd < 0) return 1;
    if (readv(event_fd, NULL, 0) != 0 || writev(event_fd, NULL, 0) != 0) return 2;
    struct iovec event_iovecs[2] = {
        {.iov_base = &value, .iov_len = 4},
        {.iov_base = (char *)&value + 4, .iov_len = 4},
    };
    if (writev(event_fd, event_iovecs, 2) >= 0 || errno != EINVAL) return 3;
    if (read(event_fd, &value, sizeof(value)) >= 0 ||
        (errno != EAGAIN && errno != EWOULDBLOCK)) {
        return 4;
    }
    uint64_t maximum = UINT64_MAX - 1;
    if (write(event_fd, &maximum, sizeof(maximum)) != (ssize_t)sizeof(maximum)) return 5;
    if (write(event_fd, &value, sizeof(value)) >= 0 ||
        (errno != EAGAIN && errno != EWOULDBLOCK)) {
        return 6;
    }
    close(event_fd);

    int timer_fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    if (timer_fd < 0) return 7;
    if (readv(timer_fd, NULL, 0) != 0) return 8;
    struct iovec timer_iovecs[2] = {
        {.iov_base = &value, .iov_len = sizeof(value)},
        {.iov_base = &value, .iov_len = 0},
    };
    if (readv(timer_fd, timer_iovecs, 2) >= 0 ||
        (errno != EAGAIN && errno != EWOULDBLOCK)) {
        return 9;
    }
    if (read(timer_fd, &value, sizeof(value)) >= 0 ||
        (errno != EAGAIN && errno != EWOULDBLOCK)) {
        return 10;
    }
    close(timer_fd);

    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR1);
    int signal_fd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
    if (signal_fd < 0) return 11;
    if (readv(signal_fd, NULL, 0) != 0) return 12;
    struct signalfd_siginfo info;
    struct iovec signal_iovec = {
        .iov_base = &info,
        .iov_len = sizeof(info),
    };
    if (readv(signal_fd, &signal_iovec, 1) >= 0 ||
        (errno != EAGAIN && errno != EWOULDBLOCK)) {
        return 13;
    }
    if (read(signal_fd, &info, sizeof(info)) >= 0 ||
        (errno != EAGAIN && errno != EWOULDBLOCK)) {
        return 14;
    }
    close(signal_fd);
    return 0;
}

int main(void) {
    const int signals[GROUP_SIZE] = {SIGUSR1, SIGHUP, SIGINT, SIGTERM};
    sigset_t blocked;
    sigemptyset(&blocked);
    for (int index = 0; index < GROUP_SIZE; index++) {
        sigaddset(&blocked, signals[index]);
    }
    if (pthread_sigmask(SIG_BLOCK, &blocked, NULL) != 0) return 1;

    struct waiter waiters[WAITER_COUNT];
    pthread_t threads[WAITER_COUNT];
    int event_read_fds[GROUP_SIZE];
    int event_write_fds[GROUP_SIZE];
    int timer_fds[GROUP_SIZE];
    int signal_fds[GROUP_SIZE];

    int slot = 0;
    for (int index = 0; index < GROUP_SIZE; index++) {
        event_read_fds[index] = eventfd(0, EFD_CLOEXEC);
        if (event_read_fds[index] < 0) return 2;
        waiters[slot] = (struct waiter){
            .kind = EVENT_READ,
            .fd = event_read_fds[index],
            .vectored = index % 2,
        };
        if (pthread_create(&threads[slot], NULL, waiter_main, &waiters[slot]) != 0) return 3;
        slot++;
    }
    for (int index = 0; index < GROUP_SIZE; index++) {
        event_write_fds[index] = eventfd(0, EFD_CLOEXEC);
        if (event_write_fds[index] < 0) return 4;
        uint64_t maximum = UINT64_MAX - 1;
        if (write(event_write_fds[index], &maximum, sizeof(maximum)) !=
            (ssize_t)sizeof(maximum)) {
            return 5;
        }
        waiters[slot] = (struct waiter){
            .kind = EVENT_WRITE,
            .fd = event_write_fds[index],
            .vectored = 0,
        };
        if (pthread_create(&threads[slot], NULL, waiter_main, &waiters[slot]) != 0) return 6;
        slot++;
    }
    for (int index = 0; index < GROUP_SIZE; index++) {
        timer_fds[index] = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC);
        if (timer_fds[index] < 0) return 7;
        waiters[slot] = (struct waiter){
            .kind = TIMER_READ,
            .fd = timer_fds[index],
            .vectored = index % 2,
        };
        if (pthread_create(&threads[slot], NULL, waiter_main, &waiters[slot]) != 0) return 8;
        slot++;
    }
    for (int index = 0; index < GROUP_SIZE; index++) {
        sigset_t mask;
        sigemptyset(&mask);
        sigaddset(&mask, signals[index]);
        signal_fds[index] = signalfd(-1, &mask, SFD_CLOEXEC);
        if (signal_fds[index] < 0) return 9;
        waiters[slot] = (struct waiter){
            .kind = SIGNAL_READ,
            .fd = signal_fds[index],
            .signo = signals[index],
            .vectored = index % 2,
        };
        if (pthread_create(&threads[slot], NULL, waiter_main, &waiters[slot]) != 0) return 10;
        slot++;
    }

    while (atomic_load_explicit(&ready, memory_order_acquire) != WAITER_COUNT) {
    }
    struct timespec before;
    if (trapped_clock_gettime(&before) != 0) return 11;
    atomic_store_explicit(&start, 1, memory_order_release);
    while (atomic_load_explicit(&entering_wait, memory_order_acquire) != WAITER_COUNT) {
    }
    struct timespec after;
    if (trapped_clock_gettime(&after) != 0) return 12;
    if (elapsed_ms(before, after) >= MAX_UNRELATED_DELAY_MS) return 13;
    puts("pollable reactor ready");
    fflush(stdout);

    uint64_t seven = 7;
    for (int index = 0; index < GROUP_SIZE; index++) {
        if (write(event_read_fds[index], &seven, sizeof(seven)) != (ssize_t)sizeof(seven)) {
            return 14;
        }
    }
    uint64_t drained = 0;
    for (int index = 0; index < GROUP_SIZE; index++) {
        if (read(event_write_fds[index], &drained, sizeof(drained)) !=
                (ssize_t)sizeof(drained) ||
            drained != UINT64_MAX - 1) {
            return 15;
        }
    }
    struct itimerspec timer = {
        .it_value.tv_nsec = 20 * 1000 * 1000,
    };
    for (int index = 0; index < GROUP_SIZE; index++) {
        if (timerfd_settime(timer_fds[index], 0, &timer, NULL) != 0) return 16;
    }
    for (int index = 0; index < GROUP_SIZE; index++) {
        if (kill(getpid(), signals[index]) != 0) return 17;
    }

    for (int index = 0; index < WAITER_COUNT; index++) {
        void *result = NULL;
        if (pthread_join(threads[index], &result) != 0 || result != NULL) return 18;
    }
    for (int index = 0; index < GROUP_SIZE; index++) {
        close(event_read_fds[index]);
        close(event_write_fds[index]);
        close(timer_fds[index]);
        close(signal_fds[index]);
    }
    if (check_nonblocking_semantics() != 0) return 19;
    puts("pollable reactor ok");
    return 0;
}
