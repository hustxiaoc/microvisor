/*
 * IPv4 raw ICMP compatibility fixture.
 *
 * Usage: raw_icmp_ping <destination>
 *
 * BusyBox ping opens AF_INET/SOCK_RAW/IPPROTO_ICMP rather than Linux's
 * unprivileged SOCK_DGRAM ping socket. This fixture sends one Echo Request
 * and verifies the raw-socket receive ABI: the returned datagram starts with
 * an IPv4 header, followed by a matching ICMP Echo Reply.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static unsigned short checksum(const void *data, size_t length) {
    const unsigned char *bytes = data;
    unsigned int sum = 0;

    while (length >= 2) {
        sum += ((unsigned int)bytes[0] << 8) | bytes[1];
        bytes += 2;
        length -= 2;
    }
    if (length != 0) {
        sum += (unsigned int)bytes[0] << 8;
    }
    while (sum >> 16) {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    return (unsigned short)~sum;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: raw_icmp_ping <destination>\n");
        return 2;
    }

    struct sockaddr_in destination = {0};
    destination.sin_family = AF_INET;
    if (inet_pton(AF_INET, argv[1], &destination.sin_addr) != 1) {
        fprintf(stderr, "invalid IPv4 destination\n");
        return 2;
    }

    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (fd < 0) {
        perror("socket");
        return 1;
    }
    int type = 0;
    socklen_t type_length = sizeof(type);
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &type_length) != 0 ||
        type != SOCK_RAW) {
        fprintf(stderr, "SO_TYPE is not SOCK_RAW\n");
        return 1;
    }
    int duplicate = dup(fd);
    if (duplicate < 0) {
        perror("dup");
        return 1;
    }
    close(fd);
    fd = duplicate;

    struct timeval timeout = {.tv_sec = 5, .tv_usec = 0};
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0) {
        perror("setsockopt");
        return 1;
    }

    struct {
        struct icmphdr header;
        unsigned char payload[8];
    } request = {0};
    request.header.type = ICMP_ECHO;
    request.header.un.echo.id = htons(0x6176);
    request.header.un.echo.sequence = htons(1);
    memcpy(request.payload, "raw-ping", sizeof(request.payload));
    request.header.checksum = htons(checksum(&request, sizeof(request)));

    if (sendto(fd, &request, sizeof(request), 0,
               (struct sockaddr *)&destination, sizeof(destination)) !=
        (ssize_t)sizeof(request)) {
        perror("sendto");
        return 1;
    }

    unsigned char packet[256];
    struct sockaddr_in source = {0};
    socklen_t source_length = sizeof(source);
    ssize_t received = recvfrom(fd, packet, sizeof(packet), 0,
                                (struct sockaddr *)&source, &source_length);
    if (received < (ssize_t)(sizeof(struct iphdr) + sizeof(struct icmphdr))) {
        perror("recvfrom");
        return 1;
    }

    const struct iphdr *ip = (const struct iphdr *)packet;
    size_t ip_length = (size_t)ip->ihl * 4;
    if (ip->version != 4 || ip_length < sizeof(struct iphdr) ||
        received < (ssize_t)(ip_length + sizeof(struct icmphdr)) ||
        ip->protocol != IPPROTO_ICMP || checksum(packet, ip_length) != 0) {
        fprintf(stderr, "invalid raw IPv4 header\n");
        return 1;
    }
    const struct icmphdr *reply = (const struct icmphdr *)(packet + ip_length);
    if (reply->type != ICMP_ECHOREPLY ||
        reply->un.echo.id != request.header.un.echo.id ||
        reply->un.echo.sequence != request.header.un.echo.sequence) {
        fprintf(stderr, "unexpected ICMP reply\n");
        return 1;
    }

    char address[INET_ADDRSTRLEN];
    if (inet_ntop(AF_INET, &source.sin_addr, address, sizeof(address)) == NULL) {
        perror("inet_ntop");
        return 1;
    }
    close(fd);
    printf("raw ping reply from %s\n", address);
    return 0;
}
