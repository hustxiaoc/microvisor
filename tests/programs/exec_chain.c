// Stage 4 fixture: the execve trampoline. execs the binary named by argv[1]
// with a fixed argument; if execve returns, something is broken.
#include <stdio.h>
#include <unistd.h>

int main(int argc, char **argv, char **envp) {
    if (argc < 2) {
        printf("usage: exec_chain <second-binary>\n");
        return 2;
    }
    printf("first: execving %s\n", argv[1]);
    fflush(stdout);
    char *new_argv[] = {"second", "from-exec", NULL};
    execve(argv[1], new_argv, envp);
    perror("execve returned");
    return 1; // must never be reached
}
