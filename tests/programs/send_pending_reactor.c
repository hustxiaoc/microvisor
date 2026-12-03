// Stage 14 fixture: blocking socket sends do not exhaust syscall workers.
//
// Sixteen TCP connections are filled with MSG_DONTWAIT until each reports
// EAGAIN. Threads then retry one byte through write(2), send(2), or
// sendmsg(2) in blocking mode. This exceeds Microvisor's maximum eight
// syscall workers. The main thread proves an unrelated trapped
// clock_gettime(2) can run, then the harness drains every peer so all pending
// sends resume.

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

enum {
    SENDER_COUNT = 16,
    FILL_CHUNK = 65536,
    MAX_FILL_BYTES = 64 * 1024 * 1024,
    MAX_UNRELATED_DELAY_MS = 2000,
};

struct sender {
    int index;
    int socket_fd;
};

static atomic_int ready;
static atomic_int start;
static atomic_int entering_send;

static long long elapsed_ms(struct timespec start_time, struct timespec end_time) {
    long long seconds = end_time.tv_sec - start_time.tv_sec;
    long long nanoseconds = end_time.tv_nsec - start_time.tv_nsec;
    return seconds * 1000 + nanoseconds / 1000000;
}

static int trapped_clock_gettime(struct timespec *value) {
    return (int)syscall(SYS_clock_gettime, CLOCK_MONOTONIC, value);
}

static int fill_send_path(int socket_fd) {
    static char payload[FILL_CHUNK];
    size_t total = 0;
    while (total < MAX_FILL_BYTES) {
        ssize_t sent = send(socket_fd, payload, sizeof(payload), MSG_DONTWAIT);
        if (sent > 0) {
            total += (size_t)sent;
            continue;
        }
        if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
        return 1;
    }
    return 1;
}

static ssize_t send_one(struct sender *sender) {
    char byte = 'x';
    switch (sender->index % 3) {
        case 0:
            return write(sender->socket_fd, &byte, 1);
        case 1:
            return send(sender->socket_fd, &byte, 1, 0);
        default: {
            struct iovec iovec = {
                .iov_base = &byte,
                .iov_len = 1,
            };
            struct msghdr message = {
                .msg_iov = &iovec,
                .msg_iovlen = 1,
            };
            return sendmsg(sender->socket_fd, &message, 0);
        }
    }
}

static void *sender_main(void *argument) {
    struct sender *sender = argument;
    atomic_fetch_add_explicit(&ready, 1, memory_order_release);
    while (!atomic_load_explicit(&start, memory_order_acquire)) {
    }
    atomic_fetch_add_explicit(&entering_send, 1, memory_order_release);
    ssize_t sent = send_one(sender);
    close(sender->socket_fd);
    return sent == 1 ? NULL : (void *)1;
}

int main(int argc, char **argv) {
    if (argc != 3) return 1;
    struct in_addr address;
    if (inet_pton(AF_INET, argv[1], &address) != 1) return 2;
    char *end = NULL;
    long port = strtol(argv[2], &end, 10);
    if (*argv[2] == '\0' || *end != '\0' || port < 1024 || port > 65535) return 3;

    struct sockaddr_in peer = {
        .sin_family = AF_INET,
        .sin_port = htons((uint16_t)port),
        .sin_addr = address,
    };
    struct sender senders[SENDER_COUNT];
    pthread_t threads[SENDER_COUNT];
    for (int index = 0; index < SENDER_COUNT; index++) {
        int socket_fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (socket_fd < 0) return 4;
        if (connect(socket_fd, (struct sockaddr *)&peer, sizeof(peer)) != 0) return 5;
        if (fill_send_path(socket_fd) != 0) return 6;
        senders[index] = (struct sender){
            .index = index,
            .socket_fd = socket_fd,
        };
        if (pthread_create(&threads[index], NULL, sender_main, &senders[index]) != 0) {
            return 7;
        }
    }
    while (atomic_load_explicit(&ready, memory_order_acquire) != SENDER_COUNT) {
    }

    struct timespec before;
    if (trapped_clock_gettime(&before) != 0) return 8;
    atomic_store_explicit(&start, 1, memory_order_release);
    while (atomic_load_explicit(&entering_send, memory_order_acquire) != SENDER_COUNT) {
    }
    struct timespec after;
    if (trapped_clock_gettime(&after) != 0) return 9;
    if (elapsed_ms(before, after) >= MAX_UNRELATED_DELAY_MS) return 10;
    puts("send reactor ready");
    fflush(stdout);

    for (int index = 0; index < SENDER_COUNT; index++) {
        void *result = NULL;
        if (pthread_join(threads[index], &result) != 0 || result != NULL) return 11;
    }
    puts("send reactor ok");
    return 0;
}
