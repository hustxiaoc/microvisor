// Stage 14 fixture: blocking TCP connects do not exhaust syscall workers.
//
// Sixteen threads enter connect(2), exceeding Microvisor's maximum eight
// syscall workers. The main thread then performs a trapped clock_gettime(2)
// and prints a marker while the harness firewall keeps every handshake
// pending. Returning from main terminates the blocked connector threads.
// Native Linux and Microvisor must produce the same output.

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

enum {
    CONNECTOR_COUNT = 16,
    MAX_UNRELATED_DELAY_MS = 2000,
};

struct connector {
    struct sockaddr_in peer;
};

static atomic_int ready;
static atomic_int start;
static atomic_int entering_connect;

static long long elapsed_ms(struct timespec start_time, struct timespec end_time) {
    long long seconds = end_time.tv_sec - start_time.tv_sec;
    long long nanoseconds = end_time.tv_nsec - start_time.tv_nsec;
    return seconds * 1000 + nanoseconds / 1000000;
}

static int trapped_clock_gettime(struct timespec *value) {
    return (int)syscall(SYS_clock_gettime, CLOCK_MONOTONIC, value);
}

static void *connector_main(void *argument) {
    struct connector *connector = argument;
    int socket_fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (socket_fd < 0) return (void *)1;
    atomic_fetch_add_explicit(&ready, 1, memory_order_release);
    while (!atomic_load_explicit(&start, memory_order_acquire)) {
    }
    atomic_fetch_add_explicit(&entering_connect, 1, memory_order_release);
    if (connect(socket_fd, (struct sockaddr *)&connector->peer, sizeof(connector->peer)) != 0) {
        close(socket_fd);
        return (void *)1;
    }
    close(socket_fd);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 3) return 1;
    struct in_addr address;
    if (inet_pton(AF_INET, argv[1], &address) != 1) return 2;
    char *end = NULL;
    long base_port = strtol(argv[2], &end, 10);
    if (*argv[2] == '\0' || *end != '\0' || base_port < 1024 ||
        base_port + CONNECTOR_COUNT > 65535) {
        return 3;
    }

    struct connector connectors[CONNECTOR_COUNT];
    pthread_t threads[CONNECTOR_COUNT];
    for (int index = 0; index < CONNECTOR_COUNT; index++) {
        connectors[index].peer = (struct sockaddr_in){
            .sin_family = AF_INET,
            .sin_port = htons((uint16_t)(base_port + index)),
            .sin_addr = address,
        };
        if (pthread_create(&threads[index], NULL, connector_main, &connectors[index]) != 0) {
            return 4;
        }
    }
    while (atomic_load_explicit(&ready, memory_order_acquire) != CONNECTOR_COUNT) {
    }

    struct timespec before;
    if (trapped_clock_gettime(&before) != 0) return 5;
    atomic_store_explicit(&start, 1, memory_order_release);
    while (atomic_load_explicit(&entering_connect, memory_order_acquire) != CONNECTOR_COUNT) {
    }
    struct timespec after;
    if (trapped_clock_gettime(&after) != 0) return 6;
    if (elapsed_ms(before, after) >= MAX_UNRELATED_DELAY_MS) return 7;
    puts("connect reactor ready");
    puts("connect reactor ok");
    return 0;
}
