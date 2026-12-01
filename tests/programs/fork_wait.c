// Stage 4 fixture: process creation — fork + wait4 with distinct exit codes.
#include <stdio.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv) {
    (void)argv;
    if (argc > 1) {
        // Announce only after the child has entered the supervised syscall
        // path, so the test can cancel a genuinely multi-process sandbox.
        pid_t child = fork();
        if (child < 0) return 1;
        if (child == 0) {
            printf("%d %d\n", getppid(), getpid());
            fflush(stdout);
            for (;;) sleep(1);
        }
        return wait4(child, NULL, 0, NULL) < 0;
    }
    int codes[3] = {11, 22, 33};
    pid_t pids[3];
    for (int i = 0; i < 3; i++) {
        pid_t p = fork();
        if (p < 0) { perror("fork"); return 1; }
        if (p == 0) {
            _exit(codes[i]); // child: exit with its code
        }
        pids[i] = p;
    }
    int ok = 1;
    for (int i = 0; i < 3; i++) {
        int status = 0;
        pid_t r = wait4(pids[i], &status, 0, NULL);
        if (r != pids[i]) { perror("wait4"); ok = 0; continue; }
        if (!WIFEXITED(status) || WEXITSTATUS(status) != codes[i]) {
            printf("child %d: bad status %x\n", i, status);
            ok = 0;
        }
    }
    // The kernel must report no more children.
    if (wait4(-1, &(int){0}, WNOHANG, NULL) != -1 || errno != ECHILD) {
        printf("wait4(-1) should have failed with ECHILD\n");
        ok = 0;
    }
    printf(ok ? "fork ok\n" : "fork FAILED\n");
    return ok ? 0 : 1;
}
