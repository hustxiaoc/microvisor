// Stage 15 fixture: unnamed AF_UNIX stream pairs are full-duplex pollable
// Sentry objects whose blocking reads do not exhaust syscall workers.

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum {
    WAITER_COUNT = 12,
    MAX_UNRELATED_DELAY_MS = 2000,
};

struct waiter {
    int fd;
    int expected;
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

static void *waiter_main(void *argument) {
    struct waiter *waiter = argument;
    atomic_fetch_add_explicit(&ready, 1, memory_order_release);
    while (!atomic_load_explicit(&start, memory_order_acquire)) {
    }
    atomic_fetch_add_explicit(&entering_wait, 1, memory_order_release);
    unsigned char value = 0;
    return read(waiter->fd, &value, 1) == 1 && value == waiter->expected
               ? NULL
               : (void *)1;
}

static int check_basic_semantics(void) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair) != 0) {
        return 1;
    }
    for (int index = 0; index < 2; index++) {
        int fd_flags = fcntl(pair[index], F_GETFD);
        int status_flags = fcntl(pair[index], F_GETFL);
        if (fd_flags < 0 || !(fd_flags & FD_CLOEXEC)) return 2;
        if (status_flags < 0 || !(status_flags & O_NONBLOCK) ||
            (status_flags & O_ACCMODE) != O_RDWR) {
            return 3;
        }
        int socket_type = 0;
        int socket_error = -1;
        socklen_t option_length = sizeof(socket_type);
        if (getsockopt(pair[index], SOL_SOCKET, SO_TYPE, &socket_type, &option_length) != 0 ||
            option_length != sizeof(socket_type) || socket_type != SOCK_STREAM) {
            return 4;
        }
        option_length = sizeof(socket_error);
        if (getsockopt(pair[index], SOL_SOCKET, SO_ERROR, &socket_error, &option_length) != 0 ||
            option_length != sizeof(socket_error) || socket_error != 0) {
            return 5;
        }
        struct sockaddr_storage address;
        socklen_t address_length = sizeof(address);
        memset(&address, 0, sizeof(address));
        if (getsockname(pair[index], (struct sockaddr *)&address, &address_length) != 0 ||
            address_length != sizeof(sa_family_t) ||
            ((struct sockaddr *)&address)->sa_family != AF_UNIX) {
            return 6;
        }
        address_length = sizeof(address);
        memset(&address, 0, sizeof(address));
        if (getpeername(pair[index], (struct sockaddr *)&address, &address_length) != 0 ||
            address_length != sizeof(sa_family_t) ||
            ((struct sockaddr *)&address)->sa_family != AF_UNIX) {
            return 7;
        }
    }

    char byte = 0;
    if (read(pair[0], &byte, 1) >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
        return 8;
    }
    if (send(pair[0], "left", 4, 0) != 4) return 9;
    if (recv(pair[1], &byte, 1, 0) != 1 || byte != 'l') return 10;
    char tail[3];
    if (read(pair[1], tail, sizeof(tail)) != 3 || memcmp(tail, "eft", 3) != 0) return 11;

    struct iovec output[2] = {
        {.iov_base = "ri", .iov_len = 2},
        {.iov_base = "ght", .iov_len = 3},
    };
    if (writev(pair[1], output, 2) != 5) return 12;
    char first[2] = {0};
    char second[3] = {0};
    struct iovec input[2] = {
        {.iov_base = first, .iov_len = sizeof(first)},
        {.iov_base = second, .iov_len = sizeof(second)},
    };
    if (readv(pair[0], input, 2) != 5 || memcmp(first, "ri", 2) != 0 ||
        memcmp(second, "ght", 3) != 0) {
        return 13;
    }

    struct pollfd poll_fd = {
        .fd = pair[0],
        .events = POLLIN | POLLOUT,
    };
    if (poll(&poll_fd, 1, 0) != 1 || !(poll_fd.revents & POLLOUT) ||
        (poll_fd.revents & POLLIN)) {
        return 14;
    }
    if (write(pair[1], "p", 1) != 1) return 15;
    poll_fd.revents = 0;
    if (poll(&poll_fd, 1, 0) != 1 || !(poll_fd.revents & POLLIN)) return 16;

    int epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (epoll_fd < 0) return 17;
    struct epoll_event interest = {
        .events = EPOLLIN,
        .data.u64 = 0x1515,
    };
    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, pair[0], &interest) != 0) return 18;
    struct epoll_event event = {0};
    if (epoll_wait(epoll_fd, &event, 1, 0) != 1 || !(event.events & EPOLLIN) ||
        event.data.u64 != 0x1515) {
        return 19;
    }
    if (read(pair[0], &byte, 1) != 1 || byte != 'p') return 20;
    close(epoll_fd);

    int duplicate = dup(pair[0]);
    if (duplicate < 0) return 21;
    close(pair[0]);
    if (write(pair[1], "d", 1) != 1 || read(duplicate, &byte, 1) != 1 || byte != 'd') {
        return 22;
    }
    close(duplicate);
    signal(SIGPIPE, SIG_IGN);
    if (write(pair[1], "x", 1) >= 0 || errno != EPIPE) return 23;
    close(pair[1]);
    return 0;
}

static int check_fork_semantics(void) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) return 1;
    pid_t child = fork();
    if (child < 0) return 2;
    if (child == 0) {
        close(pair[0]);
        char request[4] = {0};
        if (read(pair[1], request, sizeof(request)) != 4 ||
            memcmp(request, "ping", 4) != 0) {
            _exit(3);
        }
        if (write(pair[1], "pong", 4) != 4) _exit(4);
        close(pair[1]);
        _exit(0);
    }
    close(pair[1]);
    if (write(pair[0], "ping", 4) != 4) return 5;
    char reply[4] = {0};
    if (read(pair[0], reply, sizeof(reply)) != 4 || memcmp(reply, "pong", 4) != 0) {
        return 6;
    }
    char eof = 0;
    if (read(pair[0], &eof, 1) != 0) return 7;
    int status = 0;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0) {
        return 8;
    }
    close(pair[0]);
    return 0;
}

int main(void) {
    int basic = check_basic_semantics();
    if (basic != 0) return 20 + basic;
    int fork_result = check_fork_semantics();
    if (fork_result != 0) return 50 + fork_result;

    int pairs[WAITER_COUNT][2];
    struct waiter waiters[WAITER_COUNT];
    pthread_t threads[WAITER_COUNT];
    for (int index = 0; index < WAITER_COUNT; index++) {
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pairs[index]) != 0) {
            return 70;
        }
        waiters[index] = (struct waiter){
            .fd = pairs[index][0],
            .expected = index + 1,
        };
        if (pthread_create(&threads[index], NULL, waiter_main, &waiters[index]) != 0) {
            return 71;
        }
    }
    while (atomic_load_explicit(&ready, memory_order_acquire) != WAITER_COUNT) {
    }

    struct timespec before;
    if (trapped_clock_gettime(&before) != 0) return 72;
    atomic_store_explicit(&start, 1, memory_order_release);
    while (atomic_load_explicit(&entering_wait, memory_order_acquire) != WAITER_COUNT) {
    }
    struct timespec after;
    if (trapped_clock_gettime(&after) != 0) return 73;
    if (elapsed_ms(before, after) >= MAX_UNRELATED_DELAY_MS) return 74;
    puts("unix socketpair ready");
    fflush(stdout);

    for (int index = 0; index < WAITER_COUNT; index++) {
        unsigned char value = (unsigned char)(index + 1);
        if (write(pairs[index][1], &value, 1) != 1) return 75;
    }
    for (int index = 0; index < WAITER_COUNT; index++) {
        void *result = NULL;
        if (pthread_join(threads[index], &result) != 0 || result != NULL) return 76;
        close(pairs[index][0]);
        close(pairs[index][1]);
    }
    puts("unix socketpair ok");
    return 0;
}
