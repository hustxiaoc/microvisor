// Stage 24 fixture: masked wait syscalls do not exhaust syscall workers.
//
// Twelve child processes — more than Avisor's maximum eight syscall
// workers — park in a mix of ppoll(2), pselect6(2), epoll_pwait(2), and
// epoll_pwait2(2), each with a temporary signal mask that unblocks SIGUSR1.
// The parent proves an unrelated trapped clock_gettime(2) can run while all
// twelve waits are parked in the pending-syscall reactor, then wakes every
// child with SIGUSR1 and verifies through its exit status that the wait
// returned EINTR, the handler ran, and the pre-wait mask was restored.

#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/select.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef SYS_epoll_pwait2
#define SYS_epoll_pwait2 441
#endif

// The kernel sigset ABI size for raw syscalls (glibc's sigset_t is 128
// bytes; the kernel wants exactly 8).
#define KERNEL_SIGSET_SIZE 8

enum {
    WAITER_COUNT = 12,
    MAX_UNRELATED_DELAY_MS = 2000,
};

static volatile sig_atomic_t handled;

static long long elapsed_ms(struct timespec start_time, struct timespec end_time) {
    long long seconds = end_time.tv_sec - start_time.tv_sec;
    long long nanoseconds = end_time.tv_nsec - start_time.tv_nsec;
    return seconds * 1000 + nanoseconds / 1000000;
}

static int trapped_clock_gettime(struct timespec *value) {
    return (int)syscall(SYS_clock_gettime, CLOCK_MONOTONIC, value);
}

static void handle_sigusr1(int signo) {
    if (signo == SIGUSR1) handled = 1;
}

// Park in the wait selected by `kind` (0=ppoll, 1=pselect6, 2=epoll_pwait,
// 3=epoll_pwait2) with an empty temporary mask and a 10-second timeout.
// `epfd` is used only by the epoll kinds. Returns the wait's result with
// errno preserved.
static int masked_wait(int kind, int epfd) {
    sigset_t empty;
    sigemptyset(&empty);
    struct timespec ts = { 10, 0 };
    switch (kind) {
    case 0:
        return ppoll(NULL, 0, &ts, &empty);
    case 1:
        return pselect(0, NULL, NULL, NULL, &ts, &empty);
    case 2: {
        struct epoll_event events[1];
        return epoll_pwait(epfd, events, 1, 10000, &empty);
    }
    default: {
        struct epoll_event events[1];
        return (int)syscall(SYS_epoll_pwait2, epfd, events, 1, &ts, &empty,
                            KERNEL_SIGSET_SIZE);
    }
    }
}

static void child_main(int kind, int ready_fd, int start_fd) {
    struct sigaction action = {
        .sa_handler = handle_sigusr1,
    };
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGUSR1, &action, NULL) != 0) _exit(1);

    // The epoll kinds wait on an epoll fd watching a never-signaled
    // eventfd, so the wait can only end by signal or by the far timeout.
    int epfd = -1;
    if (kind >= 2) {
        epfd = epoll_create1(0);
        if (epfd < 0) _exit(2);
        int efd = eventfd(0, 0);
        if (efd < 0) _exit(3);
        struct epoll_event interest = { .events = EPOLLIN, .data.fd = efd };
        if (epoll_ctl(epfd, EPOLL_CTL_ADD, efd, &interest) != 0) _exit(4);
    }

    sigset_t blocked;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGUSR1);
    if (sigprocmask(SIG_BLOCK, &blocked, NULL) != 0) _exit(5);

    char byte = 'r';
    if (write(ready_fd, &byte, 1) != 1) _exit(6);
    if (read(start_fd, &byte, 1) != 1) _exit(7);

    errno = 0;
    if (masked_wait(kind, epfd) != -1 || errno != EINTR || !handled) _exit(8);

    sigset_t current;
    if (sigprocmask(SIG_SETMASK, NULL, &current) != 0) _exit(9);
    if (!sigismember(&current, SIGUSR1)) _exit(10);
    _exit(0);
}

int main(void) {
    int ready_pipe[2];
    int start_pipe[2];
    if (pipe(ready_pipe) != 0 || pipe(start_pipe) != 0) return 1;

    pid_t children[WAITER_COUNT];
    for (int index = 0; index < WAITER_COUNT; index++) {
        children[index] = fork();
        if (children[index] < 0) return 2;
        if (children[index] == 0) {
            close(ready_pipe[0]);
            close(start_pipe[1]);
            child_main(index % 4, ready_pipe[1], start_pipe[0]);
        }
    }
    close(ready_pipe[1]);
    close(start_pipe[0]);

    char bytes[WAITER_COUNT];
    size_t received = 0;
    while (received < sizeof(bytes)) {
        ssize_t count = read(ready_pipe[0], bytes + received, sizeof(bytes) - received);
        if (count <= 0) return 3;
        received += (size_t)count;
    }

    struct timespec before;
    if (trapped_clock_gettime(&before) != 0) return 4;
    if (write(start_pipe[1], bytes, sizeof(bytes)) != (ssize_t)sizeof(bytes)) return 5;
    struct timespec pause = {
        .tv_nsec = 50 * 1000 * 1000,
    };
    nanosleep(&pause, NULL);
    struct timespec after;
    if (trapped_clock_gettime(&after) != 0) return 6;
    if (elapsed_ms(before, after) >= MAX_UNRELATED_DELAY_MS) return 7;
    puts("wait sigmask reactor ready");
    fflush(stdout);

    for (int index = 0; index < WAITER_COUNT; index++) {
        if (kill(children[index], SIGUSR1) != 0) return 8;
    }
    for (int index = 0; index < WAITER_COUNT; index++) {
        int status = 0;
        if (waitpid(children[index], &status, 0) != children[index]) return 9;
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return 10;
    }
    puts("wait sigmask reactor ok");
    return 0;
}
