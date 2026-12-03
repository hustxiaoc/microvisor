// Stage 14 fixture: rt_sigsuspend waits do not exhaust syscall workers.
//
// Twelve child processes atomically replace their blocked SIGUSR1 mask with
// an empty mask and suspend. This exceeds Microvisor's maximum eight syscall
// workers. The parent proves an unrelated trapped clock_gettime(2) can run,
// then wakes every child and verifies old-mask restoration through its exit
// status.

#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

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

static void child_main(int ready_fd, int start_fd) {
    struct sigaction action = {
        .sa_handler = handle_sigusr1,
    };
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGUSR1, &action, NULL) != 0) _exit(1);

    sigset_t blocked;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGUSR1);
    if (sigprocmask(SIG_BLOCK, &blocked, NULL) != 0) _exit(2);

    char byte = 'r';
    if (write(ready_fd, &byte, 1) != 1) _exit(3);
    if (read(start_fd, &byte, 1) != 1) _exit(4);

    sigset_t temporary_mask;
    sigemptyset(&temporary_mask);
    errno = 0;
    if (sigsuspend(&temporary_mask) != -1 || errno != EINTR || !handled) _exit(5);

    sigset_t current;
    if (sigprocmask(SIG_SETMASK, NULL, &current) != 0) _exit(6);
    if (!sigismember(&current, SIGUSR1)) _exit(7);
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
            child_main(ready_pipe[1], start_pipe[0]);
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
    puts("sigsuspend reactor ready");
    fflush(stdout);

    for (int index = 0; index < WAITER_COUNT; index++) {
        if (kill(children[index], SIGUSR1) != 0) return 8;
    }
    for (int index = 0; index < WAITER_COUNT; index++) {
        int status = 0;
        if (waitpid(children[index], &status, 0) != children[index]) return 9;
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return 10;
    }
    puts("sigsuspend reactor ok");
    return 0;
}
