// UDP connect(2) and getsockname(2) compatibility fixture.
//
// With no arguments it verifies native loopback behavior. Under Avisor the
// test receives the TAP peer and expected sandbox source address explicitly.

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv) {
    const char *peer_ip = argc == 3 ? argv[1] : "127.0.0.1";
    const char *expected_local_ip = argc == 3 ? argv[2] : "127.0.0.1";

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return 1;

    struct sockaddr_in local = {0};
    socklen_t local_length = sizeof(local);
    if (getsockname(fd, (struct sockaddr *)&local, &local_length) != 0) return 2;
    if (local.sin_family != AF_INET || local.sin_addr.s_addr != htonl(INADDR_ANY) ||
        local.sin_port != 0) return 3;

    struct sockaddr_in peer = {
        .sin_family = AF_INET,
        .sin_port = htons(9),
    };
    if (inet_pton(AF_INET, peer_ip, &peer.sin_addr) != 1) return 4;
    if (connect(fd, (struct sockaddr *)&peer, sizeof(peer)) != 0) return 5;

    memset(&local, 0, sizeof(local));
    local_length = sizeof(local);
    if (getsockname(fd, (struct sockaddr *)&local, &local_length) != 0) return 6;
    char local_text[INET_ADDRSTRLEN];
    if (inet_ntop(AF_INET, &local.sin_addr, local_text, sizeof(local_text)) == NULL) return 7;
    if (strcmp(local_text, expected_local_ip) != 0 || local.sin_port == 0) return 8;

    struct sockaddr_in reported_peer = {0};
    socklen_t peer_length = sizeof(reported_peer);
    if (getpeername(fd, (struct sockaddr *)&reported_peer, &peer_length) != 0) return 9;
    if (reported_peer.sin_addr.s_addr != peer.sin_addr.s_addr ||
        reported_peer.sin_port != peer.sin_port) return 10;

    close(fd);
    puts("udp connect name ok");
    return 0;
}
