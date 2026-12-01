/* Stage 3 fixture: a minimal HTTP/1.0 client — the milestone binary.
 *
 * Usage: http <ip> <port> <path>
 *
 * Exercises the Stage 3 socket path end to end: socket(SOCK_STREAM),
 * connect (three-way handshake driven by smoltcp inside the Sentry), send,
 * recv until EOF (the server closes an HTTP/1.0 connection), close.
 *
 * Prints the full response to stdout and exits 0 iff the status line
 * contains " 200".
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "usage: http <ip> <port> <path>\n");
        return 2;
    }
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons((unsigned short)atoi(argv[2]));
    if (inet_pton(AF_INET, argv[1], &sa.sin_addr) != 1) {
        fprintf(stderr, "bad ip\n");
        return 2;
    }

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        return 1;
    }
    if (connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0) {
        perror("connect");
        return 1;
    }

    char req[512];
    int req_len = snprintf(req, sizeof req,
                           "GET %s HTTP/1.0\r\nHost: %s\r\n\r\n", argv[3], argv[1]);
    if (send(fd, req, (size_t)req_len, 0) != req_len) {
        perror("send");
        return 1;
    }

    /* Read the whole response until the server closes (EOF). */
    char resp[65536];
    size_t total = 0;
    for (;;) {
        ssize_t n = recv(fd, resp + total, sizeof resp - 1 - total, 0);
        if (n < 0) {
            perror("recv");
            return 1;
        }
        if (n == 0) break; /* EOF */
        total += (size_t)n;
        if (total >= sizeof resp - 1) break;
    }
    resp[total] = 0;
    close(fd);

    fputs(resp, stdout);
    return strstr(resp, " 200") != NULL ? 0 : 1;
}
