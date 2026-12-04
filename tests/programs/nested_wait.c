/*
 * Reproduce the process topology used by apt-key and shell pipelines: each
 * generation forks another process and then uses broad wait4(-1). The leaf
 * exits before its parent waits, while older traced descendants still exist.
 */
#include <errno.h>
#include <linux/sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void wait_for_any_child(void) {
    int status = 0;
    pid_t child;

    do {
        child = waitpid(-1, &status, 0);
    } while (child < 0 && errno == EINTR);

    if (child < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        _exit(20);
    }
}

static pid_t clone3_process(void) {
    struct clone_args args;

    memset(&args, 0, sizeof(args));
    args.exit_signal = SIGCHLD;
    return syscall(SYS_clone3, &args, sizeof(args));
}

int main(void) {
    pid_t middle = fork();
    if (middle < 0) {
        return 10;
    }
    if (middle == 0) {
        pid_t inner = fork();
        if (inner < 0) {
            _exit(11);
        }
        if (inner == 0) {
            pid_t leaf = clone3_process();
            if (leaf < 0) {
                _exit(12);
            }
            if (leaf == 0) {
                _exit(0);
            }
            wait_for_any_child();
            _exit(0);
        }
        wait_for_any_child();
        _exit(0);
    }

    wait_for_any_child();
    puts("nested wait ok");
    return 0;
}
