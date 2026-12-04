// Dual-stack listener regression fixture.
//
// Redis creates IPv6 and IPv4 wildcard listeners for the same port. Both
// must coexist when one Avisor interface has addresses from both families.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void) {
    const unsigned short port = 28637;
    int ipv6 = socket(AF_INET6, SOCK_STREAM, 0);
    if (ipv6 < 0) {
        perror("socket ipv6");
        return 1;
    }
    struct sockaddr_in6 address6 = {
        .sin6_family = AF_INET6,
        .sin6_port = htons(port),
        .sin6_addr = IN6ADDR_ANY_INIT,
    };
    if (bind(ipv6, (struct sockaddr *)&address6, sizeof(address6)) != 0 ||
        listen(ipv6, 1) != 0) {
        perror("listen ipv6");
        return 2;
    }

    int ipv4 = socket(AF_INET, SOCK_STREAM, 0);
    if (ipv4 < 0) {
        perror("socket ipv4");
        return 3;
    }
    struct sockaddr_in address4 = {
        .sin_family = AF_INET,
        .sin_port = htons(port),
        .sin_addr.s_addr = htonl(INADDR_ANY),
    };
    if (bind(ipv4, (struct sockaddr *)&address4, sizeof(address4)) != 0 ||
        listen(ipv4, 1) != 0) {
        perror("listen ipv4");
        return 4;
    }

    struct sockaddr_storage reported = {0};
    socklen_t length = sizeof(reported);
    if (getsockname(ipv6, (struct sockaddr *)&reported, &length) != 0 ||
        reported.ss_family != AF_INET6 || length != sizeof(struct sockaddr_in6)) {
        return 5;
    }
    length = sizeof(reported);
    if (getsockname(ipv4, (struct sockaddr *)&reported, &length) != 0 ||
        reported.ss_family != AF_INET || length != sizeof(struct sockaddr_in)) {
        return 6;
    }
    close(ipv4);
    close(ipv6);
    puts("dual stack bind ok");
    return 0;
}
