// Stage 13 fixture: verify that epoll reports inherited pipe-backed stdout
// writable before a program emits output. Node.js uses this sequence through
// libuv, so missing EPOLLOUT makes a successful process silently lose output.
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/epoll.h>
#include <unistd.h>

int main(void) {
    int flags = fcntl(STDOUT_FILENO, F_GETFL);
    if (flags < 0) {
        perror("fcntl F_GETFL");
        return 1;
    }
    if ((flags & O_ACCMODE) != O_WRONLY) {
        fprintf(stderr, "stdout access mode is not O_WRONLY: flags=%#x\n", flags);
        return 1;
    }

    int epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (epoll_fd < 0) {
        perror("epoll_create1");
        return 1;
    }

    struct epoll_event interest = {
        .events = EPOLLOUT | EPOLLET,
        .data.u64 = UINT64_C(0x5354444f5554),
    };
    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, STDOUT_FILENO, &interest) != 0) {
        perror("epoll_ctl");
        return 1;
    }

    struct epoll_event ready = {0};
    int count = epoll_wait(epoll_fd, &ready, 1, 1000);
    if (count < 0) {
        perror("epoll_wait");
        return 1;
    }
    if (count != 1 || !(ready.events & EPOLLOUT) || ready.data.u64 != interest.data.u64) {
        fprintf(stderr, "stdout did not become writable: count=%d events=%#x\n",
                count, ready.events);
        return 1;
    }

    static const char message[] = "epoll-stdout-ok\n";
    if (write(STDOUT_FILENO, message, sizeof(message) - 1) != (ssize_t)(sizeof(message) - 1)) {
        perror("write");
        return 1;
    }
    return 0;
}
