// Stage 15 fixture: pathname and abstract AF_UNIX datagrams preserve source
// names, packet boundaries, namespace lifetime, and reactor availability.

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

enum {
    RECEIVER_COUNT = 12,
    MAX_UNRELATED_DELAY_MS = 2000,
};

struct receiver {
    int fd;
};

static atomic_int ready;
static atomic_int start;
static atomic_int entering_receive;
static atomic_uint received_mask;

static socklen_t pathname_address(struct sockaddr_un *address, const char *path) {
    memset(address, 0, sizeof(*address));
    address->sun_family = AF_UNIX;
    size_t length = strlen(path);
    memcpy(address->sun_path, path, length + 1);
    return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + length + 1);
}

static socklen_t abstract_address(
    struct sockaddr_un *address,
    const char *name,
    unsigned char suffix
) {
    memset(address, 0, sizeof(*address));
    address->sun_family = AF_UNIX;
    size_t length = strlen(name);
    memcpy(address->sun_path + 1, name, length);
    address->sun_path[1 + length] = (char)suffix;
    return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + length + 2);
}

static long long elapsed_ms(struct timespec start_time, struct timespec end_time) {
    long long seconds = end_time.tv_sec - start_time.tv_sec;
    long long nanoseconds = end_time.tv_nsec - start_time.tv_nsec;
    return seconds * 1000 + nanoseconds / 1000000;
}

static int trapped_clock_gettime(struct timespec *value) {
    return (int)syscall(SYS_clock_gettime, CLOCK_MONOTONIC, value);
}

static int check_name(
    int fd,
    int peer,
    const unsigned char *expected,
    size_t expected_length
) {
    struct sockaddr_un address;
    socklen_t length = sizeof(address);
    memset(&address, 0x5a, sizeof(address));
    int result = peer
        ? getpeername(fd, (struct sockaddr *)&address, &length)
        : getsockname(fd, (struct sockaddr *)&address, &length);
    if (result != 0 ||
        length != offsetof(struct sockaddr_un, sun_path) + expected_length ||
        address.sun_family != AF_UNIX ||
        memcmp(address.sun_path, expected, expected_length) != 0) {
        return 1;
    }
    return 0;
}

static int check_basic_semantics(void) {
    char path[96];
    snprintf(path, sizeof(path), "/tmp/microvisor-dgram-%ld.sock", (long)getpid());
    unlink(path);

    struct sockaddr_un server_address;
    socklen_t server_length = pathname_address(&server_address, path);
    int server = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (server < 0 ||
        bind(server, (struct sockaddr *)&server_address, server_length) != 0) {
        return 1;
    }
    struct stat status;
    if (stat(path, &status) != 0 || !S_ISSOCK(status.st_mode)) return 2;
    if (check_name(
            server,
            0,
            (const unsigned char *)server_address.sun_path,
            strlen(path) + 1) != 0) {
        return 3;
    }

    struct sockaddr_un client_address;
    socklen_t client_length =
        abstract_address(&client_address, "microvisor-dgram-client-", 0xa5);
    int client = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    if (client < 0 ||
        bind(client, (struct sockaddr *)&client_address, client_length) != 0 ||
        connect(client, (struct sockaddr *)&server_address, server_length) != 0) {
        return 4;
    }
    if (check_name(
            client,
            0,
            (const unsigned char *)client_address.sun_path,
            client_length - offsetof(struct sockaddr_un, sun_path)) != 0 ||
        check_name(
            client,
            1,
            (const unsigned char *)server_address.sun_path,
            strlen(path) + 1) != 0) {
        return 5;
    }

    if (send(client, "abcdef", 6, 0) != 6) return 6;
    struct pollfd poll_fd = {.fd = server, .events = POLLIN};
    if (poll(&poll_fd, 1, 0) != 1 || !(poll_fd.revents & POLLIN)) return 7;
    char data[4] = {0};
    struct sockaddr_un source;
    socklen_t source_length = sizeof(source);
    memset(&source, 0x5a, sizeof(source));
    if (recvfrom(
            server,
            data,
            sizeof(data),
            0,
            (struct sockaddr *)&source,
            &source_length) != 4 ||
        memcmp(data, "abcd", 4) != 0 ||
        source_length != client_length ||
        memcmp(&source, &client_address, client_length) != 0) {
        return 8;
    }
    if (recv(server, data, sizeof(data), 0) >= 0 ||
        (errno != EAGAIN && errno != EWOULDBLOCK)) {
        return 9;
    }

    int unnamed = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (unnamed < 0 ||
        sendto(
            unnamed,
            "",
            0,
            0,
            (struct sockaddr *)&server_address,
            server_length) != 0) {
        return 10;
    }
    source_length = sizeof(source);
    memset(&source, 0x5a, sizeof(source));
    if (recvfrom(
            server,
            data,
            sizeof(data),
            0,
            (struct sockaddr *)&source,
            &source_length) != 0 ||
        source_length != 0) {
        return 11;
    }

    if (unlink(path) != 0 || stat(path, &status) == 0 || errno != ENOENT) return 12;
    errno = 0;
    if (sendto(
            unnamed,
            "x",
            1,
            0,
            (struct sockaddr *)&server_address,
            server_length) >= 0 ||
        errno != ENOENT) {
        return 13;
    }
    if (send(client, "c", 1, 0) != 1 ||
        recv(server, data, sizeof(data), 0) != 1 || data[0] != 'c') {
        return 14;
    }
    close(server);
    errno = 0;
    if (send(client, "x", 1, 0) >= 0 || errno != ECONNREFUSED) return 15;
    close(unnamed);
    close(client);
    return 0;
}

static void *receiver_main(void *argument) {
    struct receiver *receiver = argument;
    atomic_fetch_add_explicit(&ready, 1, memory_order_release);
    while (!atomic_load_explicit(&start, memory_order_acquire)) {
    }
    atomic_fetch_add_explicit(&entering_receive, 1, memory_order_release);
    unsigned char value = 0;
    struct sockaddr_un source;
    socklen_t source_length = sizeof(source);
    if (recvfrom(
            receiver->fd,
            &value,
            1,
            0,
            (struct sockaddr *)&source,
            &source_length) != 1 ||
        value < 1 || value > RECEIVER_COUNT ||
        source_length <= offsetof(struct sockaddr_un, sun_path) ||
        source.sun_family != AF_UNIX || source.sun_path[0] != 0) {
        return (void *)1;
    }
    unsigned int bit = 1u << (value - 1);
    unsigned int previous =
        atomic_fetch_or_explicit(&received_mask, bit, memory_order_acq_rel);
    return previous & bit ? (void *)1 : NULL;
}

static int check_pending_receivers(void) {
    struct sockaddr_un server_address;
    socklen_t server_length =
        abstract_address(&server_address, "microvisor-dgram-server-", 0xd6);
    int server = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (server < 0 ||
        bind(server, (struct sockaddr *)&server_address, server_length) != 0) {
        return 1;
    }

    pthread_t threads[RECEIVER_COUNT];
    struct receiver receivers[RECEIVER_COUNT];
    for (int index = 0; index < RECEIVER_COUNT; index++) {
        receivers[index] = (struct receiver){.fd = server};
        if (pthread_create(&threads[index], NULL, receiver_main, &receivers[index]) != 0) {
            return 2;
        }
    }
    while (atomic_load_explicit(&ready, memory_order_acquire) != RECEIVER_COUNT) {
    }
    struct timespec before;
    if (trapped_clock_gettime(&before) != 0) return 3;
    atomic_store_explicit(&start, 1, memory_order_release);
    while (atomic_load_explicit(&entering_receive, memory_order_acquire) !=
           RECEIVER_COUNT) {
    }
    struct timespec after;
    if (trapped_clock_gettime(&after) != 0 ||
        elapsed_ms(before, after) >= MAX_UNRELATED_DELAY_MS) {
        return 4;
    }
    puts("named unix datagrams ready");
    fflush(stdout);

    for (int index = 0; index < RECEIVER_COUNT; index++) {
        struct sockaddr_un client_address;
        socklen_t client_length = abstract_address(
            &client_address,
            "microvisor-dgram-sender-",
            (unsigned char)(index + 1)
        );
        int client = socket(AF_UNIX, SOCK_DGRAM, 0);
        if (client < 0 ||
            bind(client, (struct sockaddr *)&client_address, client_length) != 0) {
            return 5;
        }
        unsigned char value = (unsigned char)(index + 1);
        if (sendto(
                client,
                &value,
                1,
                0,
                (struct sockaddr *)&server_address,
                server_length) != 1) {
            return 6;
        }
        close(client);
    }
    for (int index = 0; index < RECEIVER_COUNT; index++) {
        void *result = NULL;
        if (pthread_join(threads[index], &result) != 0 || result != NULL) return 7;
    }
    if (atomic_load_explicit(&received_mask, memory_order_acquire) !=
        (1u << RECEIVER_COUNT) - 1) {
        return 8;
    }
    close(server);

    int rebound = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (rebound < 0 ||
        bind(rebound, (struct sockaddr *)&server_address, server_length) != 0) {
        return 9;
    }
    close(rebound);
    return 0;
}

int main(void) {
    int basic = check_basic_semantics();
    if (basic != 0) return 20 + basic;
    int pending = check_pending_receivers();
    if (pending != 0) return 60 + pending;
    puts("named unix datagrams ok");
    return 0;
}
