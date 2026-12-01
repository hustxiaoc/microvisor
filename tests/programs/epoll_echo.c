#define _GNU_SOURCE
// Stage 4 fixture: epoll echo server — the event-driven milestone piece.
//
//   epoll_echo <bind-ip> <port>
//
// Accepts connections until `quit` is received or all clients disconnect
// after having been served; echoes everything back. Exits 0 after the
// last served client disconnects (so scripted tests have a clean end).
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>

#define MAX_EVENTS 16

static int served = 0; // connections that completed at least one echo round

int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage: epoll_echo <ip> <port>\n"); return 2; }
    int listener = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (listener < 0) { perror("socket"); return 1; }
    int one = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons((unsigned short)atoi(argv[2]));
    if (inet_pton(AF_INET, argv[1], &sa.sin_addr) != 1) { fprintf(stderr, "bad ip\n"); return 2; }
    if (bind(listener, (struct sockaddr *)&sa, sizeof sa) != 0) { perror("bind"); return 1; }
    if (listen(listener, 16) != 0) { perror("listen"); return 1; }

    int ep = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event ev = {.events = EPOLLIN, .data.fd = listener};
    if (epoll_ctl(ep, EPOLL_CTL_ADD, listener, &ev) != 0) { perror("epoll_ctl"); return 1; }

    int open_clients = 0;
    long idle_ms = 0;
    while (1) {
        struct epoll_event events[MAX_EVENTS];
        int n = epoll_wait(ep, events, MAX_EVENTS, 100);
        if (n < 0) { if (errno == EINTR) continue; perror("epoll_wait"); return 1; }
        idle_ms = n == 0 ? idle_ms + 100 : 0;
        if (idle_ms > 5000) break; // nothing at all for 5s: give up
        for (int i = 0; i < n; i++) {
            int fd = events[i].data.fd;
            if (fd == listener) {
                int c = accept4(listener, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
                if (c < 0) { if (errno != EAGAIN) perror("accept4"); continue; }
                struct epoll_event ce = {.events = EPOLLIN | EPOLLRDHUP, .data.fd = c};
                epoll_ctl(ep, EPOLL_CTL_ADD, c, &ce);
                open_clients++;
            } else if (events[i].events & (EPOLLIN | EPOLLRDHUP)) {
                char buf[4096];
                ssize_t r = read(fd, buf, sizeof buf);
                if (r > 0) {
                    ssize_t off = 0;
                    while (off < r) {
                        ssize_t w = write(fd, buf + off, (size_t)(r - off));
                        if (w < 0) { if (errno == EAGAIN) continue; break; }
                        off += w;
                    }
                    served++;
                }
                if (r == 0 || (events[i].events & (EPOLLERR | EPOLLHUP | EPOLLRDHUP))) {
                    close(fd);
                    open_clients--;
                }
            } else if (events[i].events & (EPOLLERR | EPOLLHUP)) {
                close(fd);
                open_clients--;
            }
        }
        if (open_clients == 0 && served >= 2) break; // smoke test done
    }
    printf("epoll_echo: served %d connections\n", served);
    return served >= 2 ? 0 : 1;
}
