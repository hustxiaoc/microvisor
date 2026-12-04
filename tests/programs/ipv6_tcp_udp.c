// IPv6 TCP and UDP integration fixture.
//
// The host test runs one TCP reply server and one UDP echo server on the
// veth's IPv6 address. This guest verifies sockaddr_in6 parsing, TCP
// connect/send/receive, UDP sendto/recvfrom, and family-correct name reporting.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int check_address(const struct sockaddr_in6 *address,
                         const char *expected_ip,
                         unsigned short expected_port) {
    struct in6_addr expected;
    return inet_pton(AF_INET6, expected_ip, &expected) == 1 &&
           address->sin6_family == AF_INET6 &&
           memcmp(&address->sin6_addr, &expected, sizeof(expected)) == 0 &&
           ntohs(address->sin6_port) == expected_port;
}

int main(int argc, char **argv) {
    if (argc != 7) return 2;
    const char *host_ip = argv[1];
    unsigned short tcp_port = (unsigned short)atoi(argv[2]);
    unsigned short udp_port = (unsigned short)atoi(argv[3]);
    const char *sandbox_ip = argv[4];
    unsigned short listen_port = (unsigned short)atoi(argv[5]);
    unsigned short bind_port = (unsigned short)atoi(argv[6]);

    struct sockaddr_in6 tcp_peer = {
        .sin6_family = AF_INET6,
        .sin6_port = htons(tcp_port),
    };
    if (inet_pton(AF_INET6, host_ip, &tcp_peer.sin6_addr) != 1) return 3;
    int tcp = socket(AF_INET6, SOCK_STREAM, 0);
    if (tcp < 0) {
        perror("socket tcp6");
        return 4;
    }
    if (connect(tcp, (struct sockaddr *)&tcp_peer, sizeof(tcp_peer)) != 0) {
        perror("connect tcp6");
        return 5;
    }
    if (write(tcp, "tcp6", 4) != 4) return 6;
    char reply[8] = {0};
    if (read(tcp, reply, sizeof(reply)) != 5 ||
        memcmp(reply, "tcp6!", 5) != 0) {
        return 7;
    }
    struct sockaddr_in6 reported_peer = {0};
    socklen_t reported_length = sizeof(reported_peer);
    if (getpeername(tcp, (struct sockaddr *)&reported_peer,
                    &reported_length) != 0 ||
        reported_length != sizeof(reported_peer) ||
        !check_address(&reported_peer, host_ip, tcp_port)) {
        return 8;
    }
    close(tcp);

    int udp = socket(AF_INET6, SOCK_DGRAM, 0);
    if (udp < 0) {
        perror("socket udp6");
        return 9;
    }
    struct sockaddr_in6 udp_peer = {
        .sin6_family = AF_INET6,
        .sin6_port = htons(udp_port),
    };
    if (inet_pton(AF_INET6, host_ip, &udp_peer.sin6_addr) != 1) return 10;
    if (sendto(udp, "udp6", 4, 0, (struct sockaddr *)&udp_peer,
               sizeof(udp_peer)) != 4) {
        perror("sendto udp6");
        return 11;
    }
    struct sockaddr_in6 source = {0};
    socklen_t source_length = sizeof(source);
    memset(reply, 0, sizeof(reply));
    if (recvfrom(udp, reply, sizeof(reply), 0, (struct sockaddr *)&source,
                 &source_length) != 4 ||
        memcmp(reply, "udp6", 4) != 0 ||
        source_length != sizeof(source) ||
        !check_address(&source, host_ip, udp_port)) {
        return 12;
    }
    close(udp);

    int listener = socket(AF_INET6, SOCK_STREAM, 0);
    if (listener < 0) return 13;
    struct sockaddr_in6 local = {
        .sin6_family = AF_INET6,
        .sin6_port = htons(listen_port),
    };
    if (inet_pton(AF_INET6, sandbox_ip, &local.sin6_addr) != 1) return 14;
    if (bind(listener, (struct sockaddr *)&local, sizeof(local)) != 0 ||
        listen(listener, 1) != 0) {
        perror("listen tcp6");
        return 15;
    }
    struct sockaddr_in6 accepted_peer = {0};
    socklen_t accepted_length = sizeof(accepted_peer);
    int accepted = accept(listener, (struct sockaddr *)&accepted_peer,
                          &accepted_length);
    if (accepted < 0 || accepted_length != sizeof(accepted_peer) ||
        accepted_peer.sin6_family != AF_INET6) {
        return 16;
    }
    memset(reply, 0, sizeof(reply));
    if (read(accepted, reply, sizeof(reply)) != 5 ||
        memcmp(reply, "host6", 5) != 0 ||
        write(accepted, "host6!", 6) != 6) {
        return 17;
    }
    close(accepted);
    close(listener);

    int bound_udp = socket(AF_INET6, SOCK_DGRAM, 0);
    if (bound_udp < 0) return 18;
    local.sin6_port = htons(bind_port);
    if (bind(bound_udp, (struct sockaddr *)&local, sizeof(local)) != 0) {
        perror("bind udp6");
        return 19;
    }
    source_length = sizeof(source);
    memset(reply, 0, sizeof(reply));
    ssize_t received = recvfrom(bound_udp, reply, sizeof(reply), 0,
                                (struct sockaddr *)&source, &source_length);
    if (received != 5 || memcmp(reply, "hostu", 5) != 0 ||
        source_length != sizeof(source) ||
        sendto(bound_udp, reply, (size_t)received, 0,
               (struct sockaddr *)&source, source_length) != received) {
        return 20;
    }
    close(bound_udp);
    puts("ipv6 tcp udp ok");
    return 0;
}
