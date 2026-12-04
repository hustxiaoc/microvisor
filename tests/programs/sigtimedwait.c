// rt_sigtimedwait fixture: synchronous pending-signal consumption, timeout,
// blocking reactor wakeup, siginfo output, and argument validation.

#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

int main(void) {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    if (sigprocmask(SIG_BLOCK, &set, NULL) != 0) return 1;

    if (kill(getpid(), SIGUSR1) != 0) return 2;
    siginfo_t info;
    memset(&info, 0, sizeof(info));
    struct timespec zero = {0};
    int signal = sigtimedwait(&set, &info, &zero);
    if (signal != SIGUSR1 || info.si_signo != SIGUSR1) return 3;

    errno = 0;
    if (sigtimedwait(&set, NULL, &zero) != -1 || errno != EAGAIN) return 4;

    pid_t parent = getpid();
    pid_t child = fork();
    if (child < 0) return 5;
    if (child == 0) {
        struct timespec pause = {.tv_nsec = 20 * 1000 * 1000};
        nanosleep(&pause, NULL);
        _exit(kill(parent, SIGUSR1) == 0 ? 0 : 1);
    }
    struct timespec timeout = {.tv_sec = 1};
    if (sigtimedwait(&set, NULL, &timeout) != SIGUSR1) return 6;
    int status = 0;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0) return 7;

    errno = 0;
    if (syscall(SYS_rt_sigtimedwait, &set, NULL, &zero, 4) != -1 ||
        errno != EINVAL) return 8;
    struct timespec invalid = {.tv_nsec = 1000000000};
    errno = 0;
    if (sigtimedwait(&set, NULL, &invalid) != -1 || errno != EINVAL) return 9;

    puts("sigtimedwait ok");
    return 0;
}
