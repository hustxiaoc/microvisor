#define _GNU_SOURCE
// Stage 4 fixture: the Sentry-side pollables — eventfd2, timerfd, signalfd,
// pipe2, dup2, poll across mixed fds, and /proc stubs.
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/signalfd.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <unistd.h>
#include <signal.h>

static int failures = 0;
#define CHECK(cond, name) do { \
    if (!(cond)) { printf("FAIL: %s (errno=%d)\n", name, errno); failures++; } \
} while (0)

int main(void) {
    // -- eventfd2: write 7, poll, read back 7 ---------------------------
    int efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    CHECK(efd >= 0, "eventfd2 create");
    if (efd >= 0) {
        unsigned long long seven = 7, got = 0;
        CHECK(write(efd, &seven, 8) == 8, "eventfd write");
        struct pollfd pfd = {.fd = efd, .events = POLLIN};
        CHECK(poll(&pfd, 1, 1000) == 1 && (pfd.revents & POLLIN), "eventfd poll");
        CHECK(read(efd, &got, 8) == 8 && got == 7, "eventfd read");
        CHECK(read(efd, &got, 8) < 0 && errno == EAGAIN, "eventfd empty EAGAIN");
        close(efd);
    }

    // -- timerfd: 30ms one-shot -----------------------------------------
    int tfd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    CHECK(tfd >= 0, "timerfd_create");
    if (tfd >= 0) {
        struct itimerspec its = {0};
        its.it_value.tv_nsec = 30 * 1000 * 1000;
        CHECK(timerfd_settime(tfd, 0, &its, NULL) == 0, "timerfd_settime");
        unsigned long long expirations = 0;
        struct pollfd pfd = {.fd = tfd, .events = POLLIN};
        CHECK(poll(&pfd, 1, 2000) == 1, "timerfd poll ready");
        CHECK(read(tfd, &expirations, 8) == 8 && expirations >= 1, "timerfd expired");
        close(tfd);
    }

    // -- pipe2 + poll across pipe ends and eventfd ----------------------
    int p[2] = {-1, -1};
    CHECK(pipe2(p, O_NONBLOCK | O_CLOEXEC) == 0, "pipe2");
    if (p[0] >= 0) {
        CHECK(write(p[1], "hi", 2) == 2, "pipe write");
        char buf[8] = {0};
        struct pollfd pfds[2] = {
            {.fd = p[0], .events = POLLIN},
            {.fd = p[1], .events = POLLOUT},
        };
        CHECK(poll(pfds, 2, 1000) == 2, "pipe poll both");
        CHECK(read(p[0], buf, 2) == 2 && memcmp(buf, "hi", 2) == 0, "pipe read");
        close(p[0]);
        close(p[1]);
    }

    // -- dup2 + fcntl flags ---------------------------------------------
    int nullfd = open("/dev/null", O_WRONLY);
    CHECK(nullfd >= 0, "open /dev/null");
    if (nullfd >= 0) {
        int copy = 5; // a fixed target fd
        CHECK(dup2(nullfd, copy) == copy, "dup2 to fixed fd");
        int flags = fcntl(copy, F_GETFD);
        CHECK(flags >= 0, "fcntl F_GETFD");
        fcntl(copy, F_SETFD, flags | FD_CLOEXEC);
        CHECK(fcntl(copy, F_GETFD) & FD_CLOEXEC, "fcntl F_SETFD cloexec");
        close(copy);
        close(nullfd);
    }

    // -- signalfd: block USR1, queue it, read the siginfo ---------------
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR1);
    CHECK(sigprocmask(SIG_BLOCK, &mask, NULL) == 0, "sigprocmask block");
    int sfd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
    CHECK(sfd >= 0, "signalfd4");
    if (sfd >= 0) {
        CHECK(kill(getpid(), SIGUSR1) == 0, "kill self USR1");
        struct signalfd_siginfo fdsi;
        int got = -1;
        for (int tries = 0; tries < 200 && got < 0; tries++) {
            got = read(sfd, &fdsi, sizeof fdsi);
            if (got < 0 && errno != EAGAIN) break;
            usleep(10 * 1000);
        }
        CHECK(got == (int)sizeof fdsi && fdsi.ssi_signo == SIGUSR1, "signalfd read siginfo");
        close(sfd);
    }
    CHECK(sigprocmask(SIG_UNBLOCK, &mask, NULL) == 0, "sigprocmask unblock");

    // -- /proc stubs ------------------------------------------------------
    char buf[4096];
    int fd = open("/proc/self/status", O_RDONLY);
    CHECK(fd >= 0, "open /proc/self/status");
    if (fd >= 0) {
        ssize_t n = read(fd, buf, sizeof buf - 1);
        if (n >= 0) buf[n] = '\0';
        CHECK(n > 0 && strstr(buf, "Pid:") != NULL, "/proc/self/status has Pid");
        close(fd);
    }
    fd = open("/proc/meminfo", O_RDONLY);
    CHECK(fd >= 0, "open /proc/meminfo");
    if (fd >= 0) {
        ssize_t n = read(fd, buf, sizeof buf - 1);
        if (n >= 0) buf[n] = '\0';
        CHECK(n > 0 && strstr(buf, "MemTotal") != NULL, "/proc/meminfo has MemTotal");
        close(fd);
    }
    fd = open("/proc/self/cmdline", O_RDONLY);
    CHECK(fd >= 0, "open /proc/self/cmdline");
    if (fd >= 0) {
        ssize_t n = read(fd, buf, sizeof buf - 1);
        if (n >= 0) buf[n] = '\0';
        CHECK(n > 0 && strstr(buf, "pollables") != NULL, "/proc/self/cmdline argv0");
        close(fd);
    }
    const char *machine_entries[] = {"/proc/cpuinfo", "/proc/mounts"};
    for (size_t index = 0; index < sizeof machine_entries / sizeof machine_entries[0]; index++) {
        fd = open(machine_entries[index], O_RDONLY);
        CHECK(fd >= 0, machine_entries[index]);
        if (fd >= 0) {
            CHECK(read(fd, buf, sizeof buf) > 0, "machine entry contents");
            close(fd);
        }
    }

    // -- getcwd after a virtual chdir ------------------------------------
    CHECK(chdir("/etc") == 0, "chdir /etc");
    char cwd[256];
    CHECK(getcwd(cwd, sizeof cwd) != NULL && strcmp(cwd, "/etc") == 0, "getcwd /etc");
    fd = open("hostname", O_RDONLY); // relative against the virtual cwd
    CHECK(fd >= 0, "open relative after chdir");
    if (fd >= 0) close(fd);

    printf(failures ? "pollables FAILED (%d)\n" : "pollables ok\n", failures);
    return failures ? 1 : 0;
}
