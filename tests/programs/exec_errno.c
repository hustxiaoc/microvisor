// Stage 23 fixture: prove a failed virtual execve returns the expected errno
// to the old image instead of partially replacing it.
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char **argv, char **envp) {
    if (argc != 3) {
        fprintf(stderr, "usage: exec_errno PATH ERRNO\n");
        return 2;
    }

    int expected = atoi(argv[2]);
    char *new_argv[] = {"custom-zero", "tail", NULL};
    execve(argv[1], new_argv, envp);
    printf("exec errno=%d\n", errno);
    return errno == expected ? 0 : 1;
}
