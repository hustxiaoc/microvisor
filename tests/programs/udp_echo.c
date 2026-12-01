/* Stage 3 fixture: a UDP client for the echo test.
 *
 * Usage: udp_echo <ip> <port>
 *
 * Exercises socket(SOCK_DGRAM), sendto, recvfrom (with source address
 * reporting), close. Sends "ping", expects "ping" back, prints the reply's
 * source and exits 0 on echo match.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: udp_echo <ip> <port>\n");
        return 2;
    }
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons((unsigned short)atoi(argv[2]));
    if (inet_pton(AF_INET, argv[1], &sa.sin_addr) != 1) {
        fprintf(stderr, "bad ip\n");
        return 2;
    }

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        perror("socket");
        return 1;
    }
    if (sendto(fd, "ping", 4, 0, (struct sockaddr *)&sa, sizeof sa) != 4) {
        perror("sendto");
        return 1;
    }

    char buf[64];
    struct sockaddr_in from = {0};
    socklen_t from_len = sizeof from;
    ssize_t n = recvfrom(fd, buf, sizeof buf - 1, 0,
                         (struct sockaddr *)&from, &from_len);
    if (n < 0) {
        perror("recvfrom");
        return 1;
    }
    buf[n] = 0;
    close(fd);

    char src[64];
    inet_ntop(AF_INET, &from.sin_addr, src, sizeof src);
    printf("reply from %s:%d: %s\n", src, ntohs(from.sin_port), buf);
    return (n == 4 && memcmp(buf, "ping", 4) == 0) ? 0 : 1;
}
