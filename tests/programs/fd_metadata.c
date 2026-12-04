// GNU tar-style fd metadata fixture: futimens semantics plus directory mode.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

int main(void) {
    const char *path = "/tmp/avisor-fd-metadata";
    if (mkdir(path, 0700) != 0) {
        perror("mkdir");
        return 1;
    }
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        perror("open");
        return 2;
    }
    struct timespec times[2] = {
        {.tv_sec = 345678, .tv_nsec = 123456789},
        {.tv_sec = 456789, .tv_nsec = 987654321},
    };
    if (syscall(SYS_utimensat, fd, NULL, times, 0) != 0) {
        perror("utimensat fd");
        return 3;
    }
    if (fchmod(fd, 0751) != 0) {
        perror("fchmod directory");
        return 4;
    }
    struct stat statbuf;
    if (fstat(fd, &statbuf) != 0) {
        perror("fstat");
        return 5;
    }
    close(fd);
    rmdir(path);
    if ((statbuf.st_mode & 07777) != 0751 ||
        statbuf.st_atim.tv_sec != times[0].tv_sec ||
        statbuf.st_atim.tv_nsec != times[0].tv_nsec ||
        statbuf.st_mtim.tv_sec != times[1].tv_sec ||
        statbuf.st_mtim.tv_nsec != times[1].tv_nsec) {
        return 6;
    }
    puts("fd metadata ok");
    return 0;
}
