// Stage 14 fixture: blocking accept waits do not exhaust syscall workers.
//
// Sixteen threads block in accept(2) on distinct TCP listeners. This exceeds
// Microvisor's maximum eight syscall workers. Once every thread is entering
// accept, the main thread performs a trapped clock_gettime(2) and prints a
// readiness marker. The integration harness waits for that marker before it
// connects one host client to every listener, proving the clock syscall did
// not have to wait for an accept to complete.

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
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
    ACCEPTOR_COUNT = 16,
    // The integration suite runs many CPU- and network-heavy tests in
    // parallel. Two seconds tolerates scheduler contention while remaining
    // distinct from worker starvation, which cannot reach the marker at all
    // because clients are deliberately connected only after it is printed.
    MAX_UNRELATED_DELAY_MS = 2000,
};

struct acceptor {
    int index;
    int listener;
};

static atomic_int ready;
static atomic_int start;
static atomic_int entering_accept;

static long long elapsed_ms(struct timespec start_time, struct timespec end_time) {
    long long seconds = end_time.tv_sec - start_time.tv_sec;
    long long nanoseconds = end_time.tv_nsec - start_time.tv_nsec;
    return seconds * 1000 + nanoseconds / 1000000;
}

static int trapped_clock_gettime(struct timespec *value) {
    return (int)syscall(SYS_clock_gettime, CLOCK_MONOTONIC, value);
}

static void *acceptor_main(void *argument) {
    struct acceptor *acceptor = argument;
    atomic_fetch_add_explicit(&ready, 1, memory_order_release);
    while (!atomic_load_explicit(&start, memory_order_acquire)) {
    }
    atomic_fetch_add_explicit(&entering_accept, 1, memory_order_release);
    struct sockaddr_in peer = {0};
    socklen_t peer_length = sizeof(peer);
    int connection = acceptor->index == 0
                         ? accept4(acceptor->listener, (struct sockaddr *)&peer, &peer_length,
                                   SOCK_NONBLOCK | SOCK_CLOEXEC)
                         : accept(acceptor->listener, NULL, NULL);
    if (connection < 0) return (void *)1;
    if (acceptor->index == 0) {
        int status_flags = fcntl(connection, F_GETFL);
        int descriptor_flags = fcntl(connection, F_GETFD);
        if (peer_length != sizeof(peer) || peer.sin_family != AF_INET ||
            status_flags < 0 || (status_flags & O_NONBLOCK) == 0 ||
            descriptor_flags < 0 || (descriptor_flags & FD_CLOEXEC) == 0) {
            close(connection);
            return (void *)1;
        }
    }
    close(connection);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 3) return 1;

    struct in_addr address;
    if (inet_pton(AF_INET, argv[1], &address) != 1) return 2;
    char *end = NULL;
    long base_port = strtol(argv[2], &end, 10);
    if (*argv[2] == '\0' || *end != '\0' || base_port < 1024 ||
        base_port + ACCEPTOR_COUNT > 65535) {
        return 3;
    }

    struct acceptor acceptors[ACCEPTOR_COUNT];
    pthread_t threads[ACCEPTOR_COUNT];
    for (int index = 0; index < ACCEPTOR_COUNT; index++) {
        int listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (listener < 0) return 4;
        int reuse_address = 1;
        if (setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &reuse_address,
                       sizeof(reuse_address)) != 0) {
            return 5;
        }
        struct sockaddr_in socket_address = {
            .sin_family = AF_INET,
            .sin_port = htons((uint16_t)(base_port + index)),
            .sin_addr = address,
        };
        if (bind(listener, (struct sockaddr *)&socket_address, sizeof(socket_address)) != 0) {
            return 6;
        }
        if (listen(listener, 1) != 0) return 7;
        if (index == 0) {
            errno = 0;
            if (accept4(listener, NULL, NULL, 1) != -1 || errno != EINVAL) return 8;
        }
        acceptors[index].index = index;
        acceptors[index].listener = listener;
        if (pthread_create(&threads[index], NULL, acceptor_main, &acceptors[index]) != 0) {
            return 9;
        }
    }
    while (atomic_load_explicit(&ready, memory_order_acquire) != ACCEPTOR_COUNT) {
    }

    struct timespec before;
    if (trapped_clock_gettime(&before) != 0) return 10;
    atomic_store_explicit(&start, 1, memory_order_release);
    while (atomic_load_explicit(&entering_accept, memory_order_acquire) != ACCEPTOR_COUNT) {
    }

    struct timespec after;
    if (trapped_clock_gettime(&after) != 0) return 11;
    if (elapsed_ms(before, after) >= MAX_UNRELATED_DELAY_MS) return 12;
    puts("accept reactor ready");
    fflush(stdout);

    for (int index = 0; index < ACCEPTOR_COUNT; index++) {
        void *result = NULL;
        if (pthread_join(threads[index], &result) != 0 || result != NULL) return 13;
        close(acceptors[index].listener);
    }
    puts("accept reactor ok");
    return 0;
}
