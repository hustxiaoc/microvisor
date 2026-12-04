// Stage 19 fixture: vfork followed by redirected exec and wait.
//
// This is the process shape used by shells such as dash when an external
// command redirects stdout. Native Linux releases the parent at execve;
// Avisor must emulate the guest vfork with host fork semantics because its
// exec trampoline does not issue a host execve.
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc == 2) {
        return 23;
    }

    pid_t child = vfork();
    if (child < 0) {
        perror("vfork");
        return 1;
    }
    if (child == 0) {
        int null_fd = open("/dev/null", O_WRONLY);
        if (null_fd < 0) {
            _exit(101);
        }
        if (dup2(null_fd, STDOUT_FILENO) < 0) {
            _exit(102);
        }
        close(null_fd);
        execl(argv[0], argv[0], "child", NULL);
        _exit(103);
    }

    int status = 0;
    if (waitpid(child, &status, 0) != child) {
        perror("waitpid");
        return 2;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 23) {
        fprintf(stderr, "unexpected child status: %#x\n", status);
        return 3;
    }
    puts("vfork exec ok");
    return 0;
}
