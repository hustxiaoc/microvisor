// Stage 15 fixture: unnamed AF_UNIX datagram pairs preserve message
// boundaries, atomic writes, readiness, and reactor worker availability.

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

enum {
    WAITER_COUNT = 12,
    MAX_UNRELATED_DELAY_MS = 2000,
};

struct waiter {
    int fd;
};

static atomic_int ready;
static atomic_int start;
static atomic_int entering_read;
static atomic_uint received_mask;

static long long elapsed_ms(struct timespec start_time, struct timespec end_time) {
    long long seconds = end_time.tv_sec - start_time.tv_sec;
    long long nanoseconds = end_time.tv_nsec - start_time.tv_nsec;
    return seconds * 1000 + nanoseconds / 1000000;
}

static int trapped_clock_gettime(struct timespec *value) {
    return (int)syscall(SYS_clock_gettime, CLOCK_MONOTONIC, value);
}

static void *waiter_main(void *argument) {
    struct waiter *waiter = argument;
    atomic_fetch_add_explicit(&ready, 1, memory_order_release);
    while (!atomic_load_explicit(&start, memory_order_acquire)) {
    }
    atomic_fetch_add_explicit(&entering_read, 1, memory_order_release);
    unsigned char value = 0;
    if (read(waiter->fd, &value, 1) != 1 || value < 1 || value > WAITER_COUNT) {
        return (void *)1;
    }
    unsigned int bit = 1u << (value - 1);
    unsigned int previous =
        atomic_fetch_or_explicit(&received_mask, bit, memory_order_acq_rel);
    return previous & bit ? (void *)1 : NULL;
}

static int check_basic_semantics(void) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair) != 0) {
        return 1;
    }
    for (int index = 0; index < 2; index++) {
        int fd_flags = fcntl(pair[index], F_GETFD);
        int status_flags = fcntl(pair[index], F_GETFL);
        if (!(fd_flags & FD_CLOEXEC) || !(status_flags & O_NONBLOCK) ||
            (status_flags & O_ACCMODE) != O_RDWR) {
            return 2;
        }
        int socket_type = 0;
        socklen_t option_length = sizeof(socket_type);
        if (getsockopt(pair[index], SOL_SOCKET, SO_TYPE, &socket_type, &option_length) != 0 ||
            socket_type != SOCK_DGRAM || option_length != sizeof(socket_type)) {
            return 3;
        }
        struct sockaddr address;
        socklen_t address_length = sizeof(address);
        memset(&address, 0, sizeof(address));
        if (getsockname(pair[index], &address, &address_length) != 0 ||
            address.sa_family != AF_UNIX || address_length != sizeof(sa_family_t)) {
            return 4;
        }
        address_length = sizeof(address);
        memset(&address, 0, sizeof(address));
        if (getpeername(pair[index], &address, &address_length) != 0 ||
            address.sa_family != AF_UNIX || address_length != sizeof(sa_family_t)) {
            return 5;
        }
    }

    char buffer[8] = {0};
    if (recv(pair[1], buffer, sizeof(buffer), 0) >= 0 ||
        (errno != EAGAIN && errno != EWOULDBLOCK)) {
        return 6;
    }
    if (send(pair[0], "", 0, 0) != 0 || recv(pair[1], buffer, sizeof(buffer), 0) != 0) {
        return 7;
    }
    if (send(pair[0], "abcdef", 6, 0) != 6 ||
        recv(pair[1], buffer, 4, 0) != 4 || memcmp(buffer, "abcd", 4) != 0) {
        return 8;
    }
    if (recv(pair[1], buffer, sizeof(buffer), 0) >= 0 ||
        (errno != EAGAIN && errno != EWOULDBLOCK)) {
        return 9;
    }

    struct iovec output[2] = {
        {.iov_base = "vec", .iov_len = 3},
        {.iov_base = "tor", .iov_len = 3},
    };
    if (writev(pair[0], output, 2) != 6) return 10;
    int readable = -1;
    if (ioctl(pair[1], FIONREAD, &readable) != 0 || readable != 6) return 11;
    char first[2] = {0};
    char second[4] = {0};
    struct iovec input[2] = {
        {.iov_base = first, .iov_len = sizeof(first)},
        {.iov_base = second, .iov_len = sizeof(second)},
    };
    if (readv(pair[1], input, 2) != 6 || memcmp(first, "ve", 2) != 0 ||
        memcmp(second, "ctor", 4) != 0) {
        return 12;
    }

    struct pollfd poll_fd = {.fd = pair[1], .events = POLLIN | POLLOUT};
    if (poll(&poll_fd, 1, 0) != 1 || !(poll_fd.revents & POLLOUT) ||
        (poll_fd.revents & POLLIN)) {
        return 13;
    }
    if (write(pair[0], "p", 1) != 1) return 14;
    poll_fd.revents = 0;
    if (poll(&poll_fd, 1, 0) != 1 || !(poll_fd.revents & POLLIN)) return 15;

    int epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (epoll_fd < 0) return 16;
    struct epoll_event interest = {.events = EPOLLIN, .data.u64 = 0xd615};
    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, pair[1], &interest) != 0) return 17;
    struct epoll_event event = {0};
    if (epoll_wait(epoll_fd, &event, 1, 0) != 1 ||
        !(event.events & EPOLLIN) || event.data.u64 != 0xd615) {
        return 18;
    }
    if (read(pair[1], buffer, sizeof(buffer)) != 1 || buffer[0] != 'p') return 19;
    close(epoll_fd);

    int duplicate = dup(pair[1]);
    if (duplicate < 0) return 20;
    close(pair[1]);
    if (write(pair[0], "d", 1) != 1 ||
        read(duplicate, buffer, sizeof(buffer)) != 1 || buffer[0] != 'd') {
        return 21;
    }
    close(duplicate);
    errno = 0;
    if (send(pair[0], "x", 1, 0) >= 0 || errno != ECONNREFUSED) return 22;
    poll_fd = (struct pollfd){.fd = pair[0], .events = POLLIN | POLLOUT};
    if (poll(&poll_fd, 1, 0) != 1 || poll_fd.revents != POLLOUT) return 23;
    close(pair[0]);
    return 0;
}

int main(void) {
    int basic = check_basic_semantics();
    if (basic != 0) return 20 + basic;

    int pairs[WAITER_COUNT][2];
    struct waiter waiters[WAITER_COUNT];
    pthread_t threads[WAITER_COUNT];
    for (int index = 0; index < WAITER_COUNT; index++) {
        if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, pairs[index]) != 0) {
            return 60;
        }
        waiters[index] = (struct waiter){.fd = pairs[index][0]};
        if (pthread_create(&threads[index], NULL, waiter_main, &waiters[index]) != 0) {
            return 61;
        }
    }
    while (atomic_load_explicit(&ready, memory_order_acquire) != WAITER_COUNT) {
    }
    struct timespec before;
    if (trapped_clock_gettime(&before) != 0) return 62;
    atomic_store_explicit(&start, 1, memory_order_release);
    while (atomic_load_explicit(&entering_read, memory_order_acquire) != WAITER_COUNT) {
    }
    struct timespec after;
    if (trapped_clock_gettime(&after) != 0 ||
        elapsed_ms(before, after) >= MAX_UNRELATED_DELAY_MS) {
        return 63;
    }
    puts("unix datagram ready");
    fflush(stdout);

    for (int index = 0; index < WAITER_COUNT; index++) {
        unsigned char value = (unsigned char)(index + 1);
        if (write(pairs[index][1], &value, 1) != 1) return 64;
    }
    for (int index = 0; index < WAITER_COUNT; index++) {
        void *result = NULL;
        if (pthread_join(threads[index], &result) != 0 || result != NULL) return 65;
        close(pairs[index][0]);
        close(pairs[index][1]);
    }
    if (atomic_load_explicit(&received_mask, memory_order_acquire) !=
        (1u << WAITER_COUNT) - 1) {
        return 66;
    }
    puts("unix datagram ok");
    return 0;
}
