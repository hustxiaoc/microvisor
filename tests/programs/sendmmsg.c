// sendmmsg(2) compatibility fixture.
//
// Native Linux and Avisor must both transmit an ordered datagram batch,
// return the number of completed messages, and populate every msg_len.

#define _GNU_SOURCE
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

int main(void) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) != 0) return 1;
    if (sendmmsg(pair[0], NULL, 0, 0) != 0) return 2;

    char first[] = "dns-one";
    char second[] = "dns-two";
    struct iovec vectors[2] = {
        {.iov_base = first, .iov_len = sizeof(first) - 1},
        {.iov_base = second, .iov_len = sizeof(second) - 1},
    };
    struct mmsghdr messages[2] = {
        {.msg_hdr = {.msg_iov = &vectors[0], .msg_iovlen = 1}},
        {.msg_hdr = {.msg_iov = &vectors[1], .msg_iovlen = 1}},
    };

    if (sendmmsg(pair[0], messages, 2, 0) != 2) return 3;
    if (messages[0].msg_len != sizeof(first) - 1) return 4;
    if (messages[1].msg_len != sizeof(second) - 1) return 5;

    char buffer[16] = {0};
    if (recv(pair[1], buffer, sizeof(buffer), 0) != (ssize_t)(sizeof(first) - 1)) return 6;
    if (memcmp(buffer, first, sizeof(first) - 1) != 0) return 7;
    memset(buffer, 0, sizeof(buffer));
    if (recv(pair[1], buffer, sizeof(buffer), 0) != (ssize_t)(sizeof(second) - 1)) return 8;
    if (memcmp(buffer, second, sizeof(second) - 1) != 0) return 9;

    close(pair[0]);
    close(pair[1]);
    write(STDOUT_FILENO, "sendmmsg ok\n", 12);
    return 0;
}
