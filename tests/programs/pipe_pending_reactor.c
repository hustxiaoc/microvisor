// Stage 14 fixture: blocking virtual-pipe I/O does not exhaust syscall workers.
//
// Sixteen readers block on empty pipes while sixteen writers block on full
// pipes. This exceeds Microvisor's maximum eight syscall workers in both
// directions. The main thread proves an unrelated clock_gettime(2) can run,
// then supplies data and capacity so every pending operation resumes.
//
// The fixture also compares Linux's nonblocking empty/full behavior, EOF, and
// PIPE_BUF atomicity: a 4096-byte blocking write must not commit anything
// while only 2048 bytes are free.

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

enum {
    READER_COUNT = 16,
    WRITER_COUNT = 16,
    FILL_CHUNK = 4096,
    PIPE_BUF_BYTES = 4096,
    MAX_UNRELATED_DELAY_MS = 2000,
};

struct blocked_io {
    int index;
    int fd;
    char expected;
};

struct atomic_write {
    int fd;
    atomic_int entered;
    atomic_int completed;
};

static atomic_int ready;
static atomic_int start;
static atomic_int entering_io;

static long long elapsed_ms(struct timespec start_time, struct timespec end_time) {
    long long seconds = end_time.tv_sec - start_time.tv_sec;
    long long nanoseconds = end_time.tv_nsec - start_time.tv_nsec;
    return seconds * 1000 + nanoseconds / 1000000;
}

static int trapped_clock_gettime(struct timespec *value) {
    return (int)syscall(SYS_clock_gettime, CLOCK_MONOTONIC, value);
}

static int set_nonblocking(int fd, int enabled) {
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0) return 1;
    int updated = enabled ? flags | O_NONBLOCK : flags & ~O_NONBLOCK;
    return fcntl(fd, F_SETFL, updated) < 0;
}

static int fill_pipe(int fd) {
    char payload[FILL_CHUNK];
    memset(payload, 'f', sizeof(payload));
    if (set_nonblocking(fd, 1) != 0) return 1;
    for (;;) {
        ssize_t written = write(fd, payload, sizeof(payload));
        if (written > 0) continue;
        if (written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        return 1;
    }
    return set_nonblocking(fd, 0);
}

static void *reader_main(void *argument) {
    struct blocked_io *operation = argument;
    atomic_fetch_add_explicit(&ready, 1, memory_order_release);
    while (!atomic_load_explicit(&start, memory_order_acquire)) {
    }
    atomic_fetch_add_explicit(&entering_io, 1, memory_order_release);
    char bytes[2] = {0};
    ssize_t result;
    if (operation->index % 2 == 0) {
        result = read(operation->fd, bytes, 1);
        return result == 1 && bytes[0] == operation->expected ? NULL : (void *)1;
    }
    struct iovec iovecs[2] = {
        {.iov_base = &bytes[0], .iov_len = 1},
        {.iov_base = &bytes[1], .iov_len = 1},
    };
    result = readv(operation->fd, iovecs, 2);
    return result == 2 && bytes[0] == operation->expected && bytes[1] == 'v'
               ? NULL
               : (void *)1;
}

static void *writer_main(void *argument) {
    struct blocked_io *operation = argument;
    atomic_fetch_add_explicit(&ready, 1, memory_order_release);
    while (!atomic_load_explicit(&start, memory_order_acquire)) {
    }
    atomic_fetch_add_explicit(&entering_io, 1, memory_order_release);
    ssize_t result;
    if (operation->index % 2 == 0) {
        result = write(operation->fd, &operation->expected, 1);
        return result == 1 ? NULL : (void *)1;
    }
    char second = 'v';
    struct iovec iovecs[2] = {
        {.iov_base = &operation->expected, .iov_len = 1},
        {.iov_base = &second, .iov_len = 1},
    };
    result = writev(operation->fd, iovecs, 2);
    return result == 2 ? NULL : (void *)1;
}

static void *atomic_writer_main(void *argument) {
    struct atomic_write *operation = argument;
    char first[PIPE_BUF_BYTES / 2];
    char second[PIPE_BUF_BYTES / 2];
    memset(first, 'a', sizeof(first));
    memset(second, 'b', sizeof(second));
    struct iovec iovecs[2] = {
        {.iov_base = first, .iov_len = sizeof(first)},
        {.iov_base = second, .iov_len = sizeof(second)},
    };
    atomic_store_explicit(&operation->entered, 1, memory_order_release);
    ssize_t result = writev(operation->fd, iovecs, 2);
    atomic_store_explicit(&operation->completed, 1, memory_order_release);
    return result == PIPE_BUF_BYTES ? NULL : (void *)1;
}

static int drain_exact(int fd, size_t length) {
    char buffer[FILL_CHUNK];
    while (length > 0) {
        size_t requested = length < sizeof(buffer) ? length : sizeof(buffer);
        ssize_t received = read(fd, buffer, requested);
        if (received <= 0) return 1;
        length -= (size_t)received;
    }
    return 0;
}

static int check_edge_semantics(void) {
    int descriptors[2];
    if (pipe2(descriptors, O_NONBLOCK | O_CLOEXEC) != 0) return 1;
    char byte = 0;
    if (read(descriptors[0], &byte, 1) >= 0 ||
        (errno != EAGAIN && errno != EWOULDBLOCK)) {
        return 2;
    }
    struct iovec read_iovecs[2] = {
        {.iov_base = &byte, .iov_len = 1},
        {.iov_base = &byte, .iov_len = 0},
    };
    if (readv(descriptors[0], read_iovecs, 2) >= 0 ||
        (errno != EAGAIN && errno != EWOULDBLOCK)) {
        return 3;
    }
    if (fill_pipe(descriptors[1]) != 0 || set_nonblocking(descriptors[1], 1) != 0) {
        return 4;
    }
    if (write(descriptors[1], "x", 1) >= 0 ||
        (errno != EAGAIN && errno != EWOULDBLOCK)) {
        return 5;
    }
    char vector_byte = 'y';
    struct iovec write_iovecs[2] = {
        {.iov_base = &vector_byte, .iov_len = 1},
        {.iov_base = &vector_byte, .iov_len = 0},
    };
    if (writev(descriptors[1], write_iovecs, 2) >= 0 ||
        (errno != EAGAIN && errno != EWOULDBLOCK)) {
        return 6;
    }
    close(descriptors[1]);
    while (read(descriptors[0], &byte, 1) == 1) {
    }
    if (readv(descriptors[0], read_iovecs, 2) != 0) return 7;
    close(descriptors[0]);

    if (pipe(descriptors) != 0) return 8;
    close(descriptors[0]);
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) return 9;
    if (writev(descriptors[1], write_iovecs, 2) >= 0 || errno != EPIPE) return 10;
    close(descriptors[1]);
    return 0;
}

static int check_pipe_buf_atomicity(void) {
    int descriptors[2];
    if (pipe(descriptors) != 0) return 1;
    if (fill_pipe(descriptors[1]) != 0) return 2;
    if (drain_exact(descriptors[0], PIPE_BUF_BYTES / 2) != 0) return 3;

    struct atomic_write operation = {
        .fd = descriptors[1],
    };
    pthread_t thread;
    if (pthread_create(&thread, NULL, atomic_writer_main, &operation) != 0) return 4;
    while (!atomic_load_explicit(&operation.entered, memory_order_acquire)) {
    }
    struct timespec pause = {
        .tv_nsec = 50 * 1000 * 1000,
    };
    nanosleep(&pause, NULL);
    if (atomic_load_explicit(&operation.completed, memory_order_acquire)) return 5;
    if (drain_exact(descriptors[0], PIPE_BUF_BYTES / 2) != 0) return 6;

    void *result = NULL;
    if (pthread_join(thread, &result) != 0 || result != NULL) return 7;
    close(descriptors[0]);
    close(descriptors[1]);
    return 0;
}

int main(void) {
    int read_pipes[READER_COUNT][2];
    int write_pipes[WRITER_COUNT][2];
    struct blocked_io readers[READER_COUNT];
    struct blocked_io writers[WRITER_COUNT];
    pthread_t reader_threads[READER_COUNT];
    pthread_t writer_threads[WRITER_COUNT];

    for (int index = 0; index < READER_COUNT; index++) {
        if (pipe(read_pipes[index]) != 0) return 1;
        readers[index] = (struct blocked_io){
            .index = index,
            .fd = read_pipes[index][0],
            .expected = 'r',
        };
        if (pthread_create(&reader_threads[index], NULL, reader_main, &readers[index]) != 0) {
            return 2;
        }
    }
    for (int index = 0; index < WRITER_COUNT; index++) {
        if (pipe(write_pipes[index]) != 0) return 3;
        if (fill_pipe(write_pipes[index][1]) != 0) return 4;
        writers[index] = (struct blocked_io){
            .index = index,
            .fd = write_pipes[index][1],
            .expected = 'w',
        };
        if (pthread_create(&writer_threads[index], NULL, writer_main, &writers[index]) != 0) {
            return 5;
        }
    }
    while (atomic_load_explicit(&ready, memory_order_acquire) !=
           READER_COUNT + WRITER_COUNT) {
    }

    struct timespec before;
    if (trapped_clock_gettime(&before) != 0) return 6;
    atomic_store_explicit(&start, 1, memory_order_release);
    while (atomic_load_explicit(&entering_io, memory_order_acquire) !=
           READER_COUNT + WRITER_COUNT) {
    }
    struct timespec after;
    if (trapped_clock_gettime(&after) != 0) return 7;
    if (elapsed_ms(before, after) >= MAX_UNRELATED_DELAY_MS) return 8;
    puts("pipe reactor ready");
    fflush(stdout);

    for (int index = 0; index < READER_COUNT; index++) {
        size_t length = index % 2 == 0 ? 1 : 2;
        if (write(read_pipes[index][1], "rv", length) != (ssize_t)length) return 9;
    }
    for (int index = 0; index < WRITER_COUNT; index++) {
        // Linux pipe storage is page-buffered: freeing one byte does not
        // necessarily create an appendable pipe_buffer slot. Drain one full
        // page so both native Linux and Microvisor can wake the writer.
        if (drain_exact(write_pipes[index][0], FILL_CHUNK) != 0) return 10;
    }
    for (int index = 0; index < READER_COUNT; index++) {
        void *result = NULL;
        if (pthread_join(reader_threads[index], &result) != 0 || result != NULL) return 11;
        close(read_pipes[index][0]);
        close(read_pipes[index][1]);
    }
    for (int index = 0; index < WRITER_COUNT; index++) {
        void *result = NULL;
        if (pthread_join(writer_threads[index], &result) != 0 || result != NULL) return 12;
        close(write_pipes[index][0]);
        close(write_pipes[index][1]);
    }

    if (check_edge_semantics() != 0) return 13;
    if (check_pipe_buf_atomicity() != 0) return 14;
    puts("pipe reactor ok");
    return 0;
}
