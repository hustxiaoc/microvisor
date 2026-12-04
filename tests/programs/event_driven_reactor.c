// Stage 25 fixture: leave one virtual-pipe read idle long enough that the old
// two-millisecond reactor would sweep it more than one hundred times, then
// change pipe state with a write and require immediate completion.
#include <errno.h>
#include <stdio.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

int main(void) {
    int timer_fd = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC);
    if (timer_fd < 0) {
        perror("timerfd_create");
        return 1;
    }
    struct itimerspec timer = {
        .it_value = {.tv_sec = 0, .tv_nsec = 20000000},
    };
    if (timerfd_settime(timer_fd, 0, &timer, NULL) != 0) {
        perror("timerfd_settime");
        return 2;
    }

    int pipe_fds[2];
    if (pipe(pipe_fds) != 0) {
        perror("pipe");
        return 3;
    }

    pid_t child = fork();
    if (child < 0) {
        perror("fork");
        return 4;
    }
    if (child == 0) {
        close(timer_fd);
        close(pipe_fds[1]);
        char byte = 0;
        ssize_t count = read(pipe_fds[0], &byte, 1);
        _exit(count == 1 && byte == 'x' ? 0 : 5);
    }

    close(pipe_fds[0]);
    struct timespec idle = {.tv_sec = 0, .tv_nsec = 250000000};
    while (nanosleep(&idle, &idle) != 0 && errno == EINTR) {
    }
    if (write(pipe_fds[1], "x", 1) != 1) {
        perror("write");
        return 6;
    }
    close(pipe_fds[1]);
    close(timer_fd);

    int status = 0;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0) {
        return 7;
    }
    puts("event reactor ok");
    return 0;
}
