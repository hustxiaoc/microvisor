// Stage 15 fixture: pathname and abstract AF_UNIX stream listeners remain
// Sentry resources, preserve native naming, and park blocking accepts.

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
#include <sys/ioctl.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

enum {
    ACCEPT_COUNT = 12,
    MAX_UNRELATED_DELAY_MS = 2000,
};

struct accept_waiter {
    int listener;
};

static atomic_int ready;
static atomic_int start;
static atomic_int entering_accept;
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
    return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 2 + length);
}

static long long elapsed_ms(struct timespec start_time, struct timespec end_time) {
    long long seconds = end_time.tv_sec - start_time.tv_sec;
    long long nanoseconds = end_time.tv_nsec - start_time.tv_nsec;
    return seconds * 1000 + nanoseconds / 1000000;
}

static int trapped_clock_gettime(struct timespec *value) {
    return (int)syscall(SYS_clock_gettime, CLOCK_MONOTONIC, value);
}

static int check_names(int fd, const unsigned char *local, size_t local_length,
                       const unsigned char *peer, size_t peer_length) {
    struct sockaddr_un address;
    socklen_t length = sizeof(address);
    memset(&address, 0x5a, sizeof(address));
    if (getsockname(fd, (struct sockaddr *)&address, &length) != 0 ||
        length != offsetof(struct sockaddr_un, sun_path) + local_length ||
        address.sun_family != AF_UNIX ||
        memcmp(address.sun_path, local, local_length) != 0) {
        return 1;
    }
    length = sizeof(address);
    memset(&address, 0x5a, sizeof(address));
    if (getpeername(fd, (struct sockaddr *)&address, &length) != 0 ||
        length != offsetof(struct sockaddr_un, sun_path) + peer_length ||
        address.sun_family != AF_UNIX ||
        memcmp(address.sun_path, peer, peer_length) != 0) {
        return 2;
    }
    return 0;
}

static int check_pathname(void) {
    char path[96];
    snprintf(path, sizeof(path), "/tmp/microvisor-unix-%ld.sock", (long)getpid());
    unlink(path);

    struct sockaddr_un address;
    socklen_t address_length = pathname_address(&address, path);
    char existing_path[96];
    snprintf(
        existing_path,
        sizeof(existing_path),
        "/tmp/microvisor-unix-%ld.file",
        (long)getpid()
    );
    unlink(existing_path);
    int existing_file = open(existing_path, O_CREAT | O_EXCL | O_WRONLY, 0600);
    if (existing_file < 0) return 1;
    close(existing_file);
    struct sockaddr_un invalid_address;
    socklen_t invalid_length = pathname_address(&invalid_address, existing_path);
    int invalid = socket(AF_UNIX, SOCK_STREAM, 0);
    if (invalid < 0 ||
        bind(invalid, (struct sockaddr *)&invalid_address, invalid_length) == 0 ||
        errno != EADDRINUSE) {
        return 2;
    }
    close(invalid);
    unlink(existing_path);

    char missing_path[96];
    snprintf(
        missing_path,
        sizeof(missing_path),
        "/tmp/microvisor-unix-missing-%ld/socket",
        (long)getpid()
    );
    invalid_length = pathname_address(&invalid_address, missing_path);
    invalid = socket(AF_UNIX, SOCK_STREAM, 0);
    if (invalid < 0 ||
        bind(invalid, (struct sockaddr *)&invalid_address, invalid_length) == 0 ||
        errno != ENOENT) {
        return 3;
    }
    close(invalid);

    int listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listener < 0) return 4;
    if (bind(listener, (struct sockaddr *)&address, address_length) != 0) return 5;
    struct stat status;
    if (stat(path, &status) != 0 || !S_ISSOCK(status.st_mode)) return 6;
    int enabled = 1;
    if (ioctl(listener, FIONBIO, &enabled) != 0 ||
        !(fcntl(listener, F_GETFL) & O_NONBLOCK)) {
        return 4;
    }
    enabled = 0;
    if (ioctl(listener, FIONBIO, &enabled) != 0 ||
        (fcntl(listener, F_GETFL) & O_NONBLOCK)) {
        return 4;
    }
    if (listen(listener, 4) != 0) return 4;

    socklen_t name_length = sizeof(address);
    struct sockaddr_un name;
    memset(&name, 0, sizeof(name));
    if (getsockname(listener, (struct sockaddr *)&name, &name_length) != 0 ||
        name_length != address_length || memcmp(&name, &address, address_length) != 0) {
        return 5;
    }

    int client = socket(AF_UNIX, SOCK_STREAM, 0);
    if (client < 0) return 6;
    if (connect(client, (struct sockaddr *)&address, address_length) != 0) return 7;
    struct pollfd poll_fd = {.fd = listener, .events = POLLIN};
    if (poll(&poll_fd, 1, 0) != 1 || !(poll_fd.revents & POLLIN)) return 8;

    struct sockaddr_un peer;
    socklen_t peer_length = sizeof(peer);
    int server = accept4(
        listener,
        (struct sockaddr *)&peer,
        &peer_length,
        SOCK_NONBLOCK | SOCK_CLOEXEC
    );
    if (server < 0 || peer_length != sizeof(sa_family_t) || peer.sun_family != AF_UNIX) {
        return 9;
    }
    if (!(fcntl(server, F_GETFL) & O_NONBLOCK) ||
        !(fcntl(server, F_GETFD) & FD_CLOEXEC)) {
        return 10;
    }
    unsigned char unnamed[] = {0};
    if (check_names(
            client,
            unnamed,
            0,
            (const unsigned char *)address.sun_path,
            strlen(path) + 1) != 0) {
        return 11;
    }
    if (check_names(
            server,
            (const unsigned char *)address.sun_path,
            strlen(path) + 1,
            unnamed,
            0) != 0) {
        return 12;
    }
    if (write(client, "path", 4) != 4) return 13;
    int readable = -1;
    if (ioctl(server, FIONREAD, &readable) != 0 || readable != 4) return 14;
    char data[4] = {0};
    if (read(server, data, sizeof(data)) != 4 || memcmp(data, "path", 4) != 0) {
        return 14;
    }
    if (unlink(path) != 0 || stat(path, &status) == 0 || errno != ENOENT) return 15;
    int missing = socket(AF_UNIX, SOCK_STREAM, 0);
    if (missing < 0) return 16;
    if (connect(missing, (struct sockaddr *)&address, address_length) == 0 ||
        errno != ENOENT) {
        return 17;
    }
    close(missing);
    close(server);
    close(client);
    close(listener);
    return 0;
}

static void *accept_main(void *argument) {
    struct accept_waiter *waiter = argument;
    atomic_fetch_add_explicit(&ready, 1, memory_order_release);
    while (!atomic_load_explicit(&start, memory_order_acquire)) {
    }
    atomic_fetch_add_explicit(&entering_accept, 1, memory_order_release);
    int connection = accept(waiter->listener, NULL, NULL);
    if (connection < 0) return (void *)1;
    unsigned char value = 0;
    int ok = read(connection, &value, 1) == 1 && value >= 1 &&
             value <= ACCEPT_COUNT;
    if (ok) {
        unsigned int bit = 1u << (value - 1);
        unsigned int previous =
            atomic_fetch_or_explicit(&received_mask, bit, memory_order_acq_rel);
        ok = !(previous & bit);
    }
    close(connection);
    return ok ? NULL : (void *)1;
}

static int check_abstract_and_pending_accepts(void) {
    struct sockaddr_un address;
    socklen_t address_length = abstract_address(&address, "microvisor-stage15-", 0xa5);
    int listener = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listener < 0) return 1;
    if (bind(listener, (struct sockaddr *)&address, address_length) != 0 ||
        listen(listener, ACCEPT_COUNT) != 0) {
        return 2;
    }

    pthread_t threads[ACCEPT_COUNT];
    struct accept_waiter waiters[ACCEPT_COUNT];
    for (int index = 0; index < ACCEPT_COUNT; index++) {
        waiters[index] = (struct accept_waiter){
            .listener = listener,
        };
        if (pthread_create(&threads[index], NULL, accept_main, &waiters[index]) != 0) {
            return 3;
        }
    }
    while (atomic_load_explicit(&ready, memory_order_acquire) != ACCEPT_COUNT) {
    }
    struct timespec before;
    if (trapped_clock_gettime(&before) != 0) return 4;
    atomic_store_explicit(&start, 1, memory_order_release);
    while (atomic_load_explicit(&entering_accept, memory_order_acquire) != ACCEPT_COUNT) {
    }
    struct timespec after;
    if (trapped_clock_gettime(&after) != 0 ||
        elapsed_ms(before, after) >= MAX_UNRELATED_DELAY_MS) {
        return 5;
    }
    puts("named unix accepts ready");
    fflush(stdout);

    for (int index = 0; index < ACCEPT_COUNT; index++) {
        int client = socket(AF_UNIX, SOCK_STREAM, 0);
        if (client < 0 ||
            connect(client, (struct sockaddr *)&address, address_length) != 0) {
            return 6;
        }
        unsigned char value = (unsigned char)(index + 1);
        if (write(client, &value, 1) != 1) return 7;
        close(client);
    }
    for (int index = 0; index < ACCEPT_COUNT; index++) {
        void *result = NULL;
        if (pthread_join(threads[index], &result) != 0 || result != NULL) return 8;
    }
    if (atomic_load_explicit(&received_mask, memory_order_acquire) !=
        (1u << ACCEPT_COUNT) - 1) {
        return 8;
    }
    close(listener);

    int rebound = socket(AF_UNIX, SOCK_STREAM, 0);
    if (rebound < 0 ||
        bind(rebound, (struct sockaddr *)&address, address_length) != 0) {
        return 9;
    }
    close(rebound);
    return 0;
}

int main(void) {
    int pathname = check_pathname();
    if (pathname != 0) return 20 + pathname;
    int abstract = check_abstract_and_pending_accepts();
    if (abstract != 0) return 60 + abstract;
    puts("named unix streams ok");
    return 0;
}
