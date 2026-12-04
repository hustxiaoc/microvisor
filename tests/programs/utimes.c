// utimes(2) fixture: path timestamp mutation through the Gofer.
#include <stdio.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

int main(void) {
    const char *path = "/tmp/avisor-utimes";
    FILE *file = fopen(path, "w");
    if (!file) return 1;
    fclose(file);
    struct timeval times[2] = {
        {.tv_sec = 123456, .tv_usec = 111222},
        {.tv_sec = 234567, .tv_usec = 333444},
    };
    if (utimes(path, times) != 0) {
        perror("utimes");
        return 2;
    }
    struct stat statbuf;
    if (stat(path, &statbuf) != 0) return 3;
    unlink(path);
    if (statbuf.st_atim.tv_sec != times[0].tv_sec ||
        statbuf.st_atim.tv_nsec != times[0].tv_usec * 1000 ||
        statbuf.st_mtim.tv_sec != times[1].tv_sec ||
        statbuf.st_mtim.tv_nsec != times[1].tv_usec * 1000) {
        return 4;
    }
    puts("utimes ok");
    return 0;
}
