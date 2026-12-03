// Stage 15 fixture: Unix sendmsg/recvmsg transfer virtual descriptors and
// credentials without exhausting the syscall worker pool.

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

enum {
    WAITER_COUNT = 12,
    MAX_UNRELATED_DELAY_MS = 2000,
};

struct waiter {
    int fd;
};

static atomic_int ready;
static atomic_int start;
static atomic_int entering_receive;
static atomic_uint received_mask;

static long long elapsed_ms(struct timespec start_time, struct timespec end_time) {
    long long seconds = end_time.tv_sec - start_time.tv_sec;
    long long nanoseconds = end_time.tv_nsec - start_time.tv_nsec;
    return seconds * 1000 + nanoseconds / 1000000;
}

static int trapped_clock_gettime(struct timespec *value) {
    return (int)syscall(SYS_clock_gettime, CLOCK_MONOTONIC, value);
}

static int send_rights(int fd, const void *data, size_t length, int *rights, size_t count) {
    struct iovec iovec = {.iov_base = (void *)data, .iov_len = length};
    char control[CMSG_SPACE(sizeof(int) * 4)] = {0};
    struct msghdr message = {
        .msg_iov = &iovec,
        .msg_iovlen = 1,
        .msg_control = control,
        .msg_controllen = CMSG_SPACE(sizeof(int) * count),
    };
    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(int) * count);
    memcpy(CMSG_DATA(header), rights, sizeof(int) * count);
    return (int)sendmsg(fd, &message, 0);
}

static int check_datagram_controls(void) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) != 0) return 1;
    int enabled = 1;
    if (setsockopt(pair[1], SOL_SOCKET, SO_PASSCRED, &enabled, sizeof(enabled)) != 0) {
        return 2;
    }
    socklen_t option_length = sizeof(enabled);
    int option = 0;
    if (getsockopt(pair[1], SOL_SOCKET, SO_PASSCRED, &option, &option_length) != 0 ||
        option != 1 || option_length != sizeof(option)) {
        return 3;
    }

    int pipe_fds[2];
    if (pipe2(pipe_fds, O_CLOEXEC) != 0) return 4;
    if (send_rights(pair[0], "R", 1, &pipe_fds[1], 1) != 1) return 5;
    close(pipe_fds[1]);

    char byte = 0;
    struct iovec iovec = {.iov_base = &byte, .iov_len = 1};
    char control[CMSG_SPACE(sizeof(int)) + CMSG_SPACE(sizeof(struct ucred))] = {0};
    struct msghdr message = {
        .msg_iov = &iovec,
        .msg_iovlen = 1,
        .msg_control = control,
        .msg_controllen = sizeof(control),
    };
    if (recvmsg(pair[1], &message, MSG_CMSG_CLOEXEC) != 1 || byte != 'R') return 6;

    int received_fd = -1;
    int saw_credentials = 0;
    for (struct cmsghdr *header = CMSG_FIRSTHDR(&message);
         header != NULL;
         header = CMSG_NXTHDR(&message, header)) {
        if (header->cmsg_level != SOL_SOCKET) return 7;
        if (header->cmsg_type == SCM_RIGHTS &&
            header->cmsg_len >= CMSG_LEN(sizeof(int))) {
            memcpy(&received_fd, CMSG_DATA(header), sizeof(received_fd));
        } else if (header->cmsg_type == SCM_CREDENTIALS &&
                   header->cmsg_len == CMSG_LEN(sizeof(struct ucred))) {
            struct ucred credentials;
            memcpy(&credentials, CMSG_DATA(header), sizeof(credentials));
            if (credentials.pid != getpid() ||
                credentials.uid != getuid() ||
                credentials.gid != getgid()) {
                return 8;
            }
            saw_credentials = 1;
        }
    }
    if (received_fd < 0 || !saw_credentials ||
        !(fcntl(received_fd, F_GETFD) & FD_CLOEXEC)) {
        return 9;
    }
    if (write(received_fd, "p", 1) != 1) return 10;
    char pipe_byte = 0;
    if (read(pipe_fds[0], &pipe_byte, 1) != 1 || pipe_byte != 'p') return 11;
    close(received_fd);
    close(pipe_fds[0]);

    int null_fds[3];
    for (int index = 0; index < 3; index++) {
        null_fds[index] = open("/dev/null", O_RDONLY);
        if (null_fds[index] < 0) return 12;
    }
    if (send_rights(pair[0], "T", 1, null_fds, 3) != 1) return 13;
    for (int index = 0; index < 3; index++) close(null_fds[index]);
    char tiny[CMSG_SPACE(sizeof(int))] = {0};
    message = (struct msghdr){
        .msg_iov = &iovec,
        .msg_iovlen = 1,
        .msg_control = tiny,
        .msg_controllen = sizeof(tiny),
    };
    if (recvmsg(pair[1], &message, 0) != 1 || byte != 'T' ||
        !(message.msg_flags & MSG_CTRUNC)) {
        return 14;
    }
    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    if (header != NULL && header->cmsg_type == SCM_RIGHTS) {
        size_t count = (header->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        int *fds = (int *)CMSG_DATA(header);
        for (size_t index = 0; index < count; index++) close(fds[index]);
    }

    char credential_control[CMSG_SPACE(sizeof(struct ucred))] = {0};
    struct ucred credentials = {
        .pid = getpid(),
        .uid = getuid(),
        .gid = getgid(),
    };
    iovec = (struct iovec){.iov_base = "C", .iov_len = 1};
    message = (struct msghdr){
        .msg_iov = &iovec,
        .msg_iovlen = 1,
        .msg_control = credential_control,
        .msg_controllen = sizeof(credential_control),
    };
    header = CMSG_FIRSTHDR(&message);
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_CREDENTIALS;
    header->cmsg_len = CMSG_LEN(sizeof(credentials));
    memcpy(CMSG_DATA(header), &credentials, sizeof(credentials));
    if (sendmsg(pair[0], &message, 0) != 1) return 15;
    iovec = (struct iovec){.iov_base = &byte, .iov_len = 1};
    memset(control, 0, sizeof(control));
    message = (struct msghdr){
        .msg_iov = &iovec,
        .msg_iovlen = 1,
        .msg_control = control,
        .msg_controllen = sizeof(control),
    };
    if (recvmsg(pair[1], &message, 0) != 1 || byte != 'C') return 16;

    close(pair[0]);
    close(pair[1]);
    return 0;
}

static int check_stream_controls(void) {
    int pair[2];
    int pipe_fds[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0 || pipe(pipe_fds) != 0) {
        return 1;
    }
    int enabled = 1;
    if (setsockopt(pair[1], SOL_SOCKET, SO_PASSCRED, &enabled, sizeof(enabled)) != 0) {
        return 2;
    }
    if (send_rights(pair[0], "stream", 6, &pipe_fds[1], 1) != 6) return 3;
    close(pipe_fds[1]);

    char first[2] = {0};
    char second[4] = {0};
    struct iovec iovecs[2] = {
        {.iov_base = first, .iov_len = sizeof(first)},
        {.iov_base = second, .iov_len = sizeof(second)},
    };
    char control[CMSG_SPACE(sizeof(int)) + CMSG_SPACE(sizeof(struct ucred))] = {0};
    struct msghdr message = {
        .msg_iov = iovecs,
        .msg_iovlen = 2,
        .msg_control = control,
        .msg_controllen = sizeof(control),
    };
    if (recvmsg(pair[1], &message, 0) != 6 ||
        memcmp(first, "st", 2) != 0 || memcmp(second, "ream", 4) != 0) {
        return 4;
    }
    int received_fd = -1;
    int saw_credentials = 0;
    for (struct cmsghdr *header = CMSG_FIRSTHDR(&message);
         header != NULL;
         header = CMSG_NXTHDR(&message, header)) {
        if (header->cmsg_type == SCM_RIGHTS) {
            memcpy(&received_fd, CMSG_DATA(header), sizeof(received_fd));
        } else if (header->cmsg_type == SCM_CREDENTIALS) {
            saw_credentials = 1;
        }
    }
    if (received_fd < 0 || !saw_credentials) return 5;
    if (write(received_fd, "s", 1) != 1) return 6;
    char byte = 0;
    if (read(pipe_fds[0], &byte, 1) != 1 || byte != 's') return 7;
    close(received_fd);
    close(pipe_fds[0]);
    close(pair[0]);
    close(pair[1]);
    return 0;
}

static void *waiter_main(void *argument) {
    struct waiter *waiter = argument;
    atomic_fetch_add_explicit(&ready, 1, memory_order_release);
    while (!atomic_load_explicit(&start, memory_order_acquire)) {
    }
    atomic_fetch_add_explicit(&entering_receive, 1, memory_order_release);
    unsigned char value = 0;
    struct iovec iovec = {.iov_base = &value, .iov_len = 1};
    struct msghdr message = {.msg_iov = &iovec, .msg_iovlen = 1};
    if (recvmsg(waiter->fd, &message, 0) != 1 ||
        value < 1 || value > WAITER_COUNT) {
        return (void *)1;
    }
    unsigned int bit = 1u << (value - 1);
    unsigned int previous =
        atomic_fetch_or_explicit(&received_mask, bit, memory_order_acq_rel);
    return previous & bit ? (void *)1 : NULL;
}

static int check_pending_recvmsg(void) {
    int pairs[WAITER_COUNT][2];
    struct waiter waiters[WAITER_COUNT];
    pthread_t threads[WAITER_COUNT];
    for (int index = 0; index < WAITER_COUNT; index++) {
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pairs[index]) != 0) return 1;
        waiters[index] = (struct waiter){.fd = pairs[index][0]};
        if (pthread_create(&threads[index], NULL, waiter_main, &waiters[index]) != 0) {
            return 2;
        }
    }
    while (atomic_load_explicit(&ready, memory_order_acquire) != WAITER_COUNT) {
    }
    struct timespec before;
    if (trapped_clock_gettime(&before) != 0) return 3;
    atomic_store_explicit(&start, 1, memory_order_release);
    while (atomic_load_explicit(&entering_receive, memory_order_acquire) != WAITER_COUNT) {
    }
    struct timespec after;
    if (trapped_clock_gettime(&after) != 0 ||
        elapsed_ms(before, after) >= MAX_UNRELATED_DELAY_MS) {
        return 4;
    }
    puts("unix ancillary ready");
    fflush(stdout);
    for (int index = 0; index < WAITER_COUNT; index++) {
        unsigned char value = (unsigned char)(index + 1);
        struct iovec iovec = {.iov_base = &value, .iov_len = 1};
        struct msghdr message = {.msg_iov = &iovec, .msg_iovlen = 1};
        if (sendmsg(pairs[index][1], &message, 0) != 1) return 5;
    }
    for (int index = 0; index < WAITER_COUNT; index++) {
        void *result = NULL;
        if (pthread_join(threads[index], &result) != 0 || result != NULL) return 6;
        close(pairs[index][0]);
        close(pairs[index][1]);
    }
    return atomic_load_explicit(&received_mask, memory_order_acquire) ==
        (1u << WAITER_COUNT) - 1 ? 0 : 7;
}

int main(void) {
    int datagram = check_datagram_controls();
    if (datagram != 0) return 20 + datagram;
    int stream = check_stream_controls();
    if (stream != 0) return 60 + stream;
    int pending = check_pending_recvmsg();
    if (pending != 0) return 80 + pending;
    puts("unix ancillary ok");
    return 0;
}
