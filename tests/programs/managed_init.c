// Stage 20 managed-container init: mutate sandbox-wide virtual state, publish
// a tmpfs marker, and remain alive while another CLI session executes a peer.
#include <stdio.h>
#include <unistd.h>

int main(void) {
    if (getpid() != 1 || getppid() != 0) {
        fprintf(stderr, "managed init identity pid=%d ppid=%d\n",
                getpid(), getppid());
        return 1;
    }
    if (sethostname("managed-shared", 14) != 0) {
        perror("sethostname");
        return 2;
    }
    FILE *marker = fopen("/shared/marker", "w");
    if (!marker) {
        perror("fopen marker");
        return 3;
    }
    fputs("same-kernel\n", marker);
    fclose(marker);
    puts("managed init ready");
    fflush(stdout);
    sleep(30);
    return 0;
}
