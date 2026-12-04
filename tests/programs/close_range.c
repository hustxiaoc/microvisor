// close_range(2) fixture: sparse range close and CLOEXEC marking.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/close_range.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(void) {
    int first[2];
    int second[2];
    if (pipe(first) != 0 || pipe(second) != 0) {
        perror("pipe");
        return 1;
    }

    if (syscall(SYS_close_range, first[0], first[1],
                CLOSE_RANGE_CLOEXEC) != 0) {
        perror("close_range CLOEXEC");
        return 2;
    }
    if (fcntl(first[0], F_GETFD) != FD_CLOEXEC ||
        fcntl(first[1], F_GETFD) != FD_CLOEXEC) {
        fprintf(stderr, "CLOEXEC range was not marked\n");
        return 3;
    }

    if (syscall(SYS_close_range, first[0], ~0U, 0) != 0) {
        perror("close_range");
        return 4;
    }
    errno = 0;
    if (write(second[1], "x", 1) != -1 || errno != EBADF) {
        fprintf(stderr, "range descriptor remained open\n");
        return 5;
    }
    puts("close range ok");
    return 0;
}
