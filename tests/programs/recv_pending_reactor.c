// Stage 14 fixture: blocking socket receives do not exhaust syscall workers.
//
// Sixteen connected TCP sockets are distributed across read(2), recvfrom(2),
// and recvmsg(2). Every receiver blocks before the main thread performs a
// trapped clock_gettime(2), exceeding Microvisor's maximum eight syscall
// workers. The harness waits for the progress marker, then writes one byte to
// every connection and verifies that all pending receive forms resume.

#define _GNU_SOURCE
#include <arpa/inet.h>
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
    RECEIVER_COUNT = 16,
    MAX_UNRELATED_DELAY_MS = 2000,
};

struct receiver {
    int index;
    int socket_fd;
};

static atomic_int ready;
static atomic_int start;
static atomic_int entering_recv;

static long long elapsed_ms(struct timespec start_time, struct timespec end_time) {
    long long seconds = end_time.tv_sec - start_time.tv_sec;
    long long nanoseconds = end_time.tv_nsec - start_time.tv_nsec;
    return seconds * 1000 + nanoseconds / 1000000;
}

static int trapped_clock_gettime(struct timespec *value) {
    return (int)syscall(SYS_clock_gettime, CLOCK_MONOTONIC, value);
}

static ssize_t receive_one(struct receiver *receiver, char *byte) {
    switch (receiver->index % 3) {
        case 0:
            return read(receiver->socket_fd, byte, 1);
        case 1:
            return recvfrom(receiver->socket_fd, byte, 1, 0, NULL, NULL);
        default: {
            char unused = 0;
            struct iovec iovecs[2] = {
                {.iov_base = byte, .iov_len = 1},
                {.iov_base = &unused, .iov_len = 1},
            };
            struct msghdr message = {
                .msg_iov = iovecs,
                .msg_iovlen = 2,
            };
            ssize_t received = recvmsg(receiver->socket_fd, &message, 0);
            if (received == 1 &&
                (message.msg_flags != 0 || message.msg_controllen != 0)) {
                return -1;
            }
            return received;
        }
    }
}

static void *receiver_main(void *argument) {
    struct receiver *receiver = argument;
    atomic_fetch_add_explicit(&ready, 1, memory_order_release);
    while (!atomic_load_explicit(&start, memory_order_acquire)) {
    }
    atomic_fetch_add_explicit(&entering_recv, 1, memory_order_release);
    char byte = 0;
    ssize_t received = receive_one(receiver, &byte);
    close(receiver->socket_fd);
    return received == 1 && byte == 'x' ? NULL : (void *)1;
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
    struct receiver receivers[RECEIVER_COUNT];
    pthread_t threads[RECEIVER_COUNT];
    for (int index = 0; index < RECEIVER_COUNT; index++) {
        int socket_fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (socket_fd < 0) return 4;
        if (connect(socket_fd, (struct sockaddr *)&peer, sizeof(peer)) != 0) return 5;
        receivers[index] = (struct receiver){
            .index = index,
            .socket_fd = socket_fd,
        };
        if (pthread_create(&threads[index], NULL, receiver_main, &receivers[index]) != 0) {
            return 6;
        }
    }
    while (atomic_load_explicit(&ready, memory_order_acquire) != RECEIVER_COUNT) {
    }

    struct timespec before;
    if (trapped_clock_gettime(&before) != 0) return 7;
    atomic_store_explicit(&start, 1, memory_order_release);
    while (atomic_load_explicit(&entering_recv, memory_order_acquire) != RECEIVER_COUNT) {
    }
    struct timespec after;
    if (trapped_clock_gettime(&after) != 0) return 8;
    if (elapsed_ms(before, after) >= MAX_UNRELATED_DELAY_MS) return 9;
    puts("recv reactor ready");
    fflush(stdout);

    for (int index = 0; index < RECEIVER_COUNT; index++) {
        void *result = NULL;
        if (pthread_join(threads[index], &result) != 0 || result != NULL) return 10;
    }
    puts("recv reactor ok");
    return 0;
}
