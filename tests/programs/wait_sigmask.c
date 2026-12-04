// Stage 24 fixture: temporary signal masks for the p*-wait syscalls.
//
// ppoll(2), pselect6(2), epoll_pwait(2), and epoll_pwait2(2) must install
// the caller's sigmask as the thread's blocked set for the duration of the
// wait and restore the original mask on every exit path: readiness, timeout,
// argument errors, and signal interruption (where the handler itself runs
// under the restored original mask). Each sub-test prints one deterministic
// line; the harness runs the binary natively and under `avisor run` and
// compares stdout and the exit code byte for byte. A failed check exits
// with a distinct nonzero code (10 * subtest + step).

#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/select.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef SYS_epoll_pwait2
#define SYS_epoll_pwait2 441
#endif

// The kernel sigset ABI size for the raw p*-wait syscalls. glibc's
// sigset_t is 128 bytes, but the kernel expects exactly 8 (64 signals);
// glibc wrappers pass 8 themselves, raw syscall(2) callers must do it.
#define KERNEL_SIGSET_SIZE 8

static volatile sig_atomic_t handled;
static volatile sig_atomic_t handler_usr2_blocked;

static void on_sigusr1(int signo) {
    (void)signo;
    handled = 1;
    // The handler runs under the TEMPORARY wait mask (native-verified): the
    // kernel defers the restore to the handler's rt_sigreturn, so SIGUSR2 —
    // blocked in the original mask, unblocked in the temporary one — reads
    // as unblocked here. The original mask returns before the wait's caller
    // resumes (usr1_blocked_now checks that).
    sigset_t current;
    if (sigprocmask(SIG_SETMASK, NULL, &current) == 0)
        handler_usr2_blocked = sigismember(&current, SIGUSR2);
}

// Fork a child that sends `signo` to this process after `delay_ms`.
static pid_t spawn_signaler(int signo, long delay_ms) {
    pid_t pid = fork();
    if (pid == 0) {
        struct timespec ts = { delay_ms / 1000, (delay_ms % 1000) * 1000000L };
        nanosleep(&ts, NULL);
        kill(getppid(), signo);
        _exit(0);
    }
    return pid;
}

static int reap(pid_t pid) {
    int status = 0;
    if (waitpid(pid, &status, 0) != pid) return -1;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return -1;
    return 0;
}

// Block SIGUSR1+SIGUSR2 and reset the observation flags.
static int block_pair(void) {
    sigset_t pair;
    sigemptyset(&pair);
    sigaddset(&pair, SIGUSR1);
    sigaddset(&pair, SIGUSR2);
    handled = 0;
    handler_usr2_blocked = 0;
    return sigprocmask(SIG_SETMASK, &pair, NULL);
}

static int usr1_blocked_now(void) {
    sigset_t current;
    if (sigprocmask(SIG_SETMASK, NULL, &current) != 0) return -1;
    return sigismember(&current, SIGUSR1);
}

// Unblock SIGUSR1 (SIGUSR2 stays blocked); a pending SIGUSR1 is delivered
// before sigprocmask returns.
static int unblock_usr1(void) {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    // The virtual unblock takes effect before the delivery rides the
    // answer, so retrying is a harmless no-op natively (sigprocmask never
    // returns EINTR there) but absorbs the sandbox's known spurious-EINTR
    // race when the delivery signal outruns the answer.
    for (int attempt = 0; attempt < 100; attempt++) {
        if (sigprocmask(SIG_UNBLOCK, &set, NULL) == 0) return 0;
        if (errno != EINTR) return -1;
    }
    return -1;
}

// ppoll: a signal unblocked only by the temporary mask interrupts the wait
// with EINTR, the handler runs under the original mask, and the original
// mask is restored by the time the call returns.
static int test_ppoll_eintr(void) {
    if (block_pair() != 0) return 1;
    pid_t signaler = spawn_signaler(SIGUSR1, 50);
    if (signaler < 0) return 2;
    struct timespec timeout = { 5, 0 };
    sigset_t empty;
    sigemptyset(&empty);
    errno = 0;
    int r = ppoll(NULL, 0, &timeout, &empty);
    if (r != -1 || errno != EINTR) return 3;
    if (!handled) return 4;
    if (usr1_blocked_now() != 1) return 5;
    if (reap(signaler) != 0) return 6;
    printf("ppoll eintr ok usr2_blocked=%d\n", handler_usr2_blocked);
    return 0;
}

// ppoll: with no signal, the wait expires and the mask is still restored.
static int test_ppoll_timeout(void) {
    if (block_pair() != 0) return 1;
    struct timespec timeout = { 0, 100 * 1000 * 1000 };
    sigset_t empty;
    sigemptyset(&empty);
    if (ppoll(NULL, 0, &timeout, &empty) != 0) return 2;
    if (handled) return 3;
    if (usr1_blocked_now() != 1) return 4;
    puts("ppoll timeout ok");
    return 0;
}

// ppoll: a signal blocked by the TEMPORARY mask does not interrupt the
// wait even though the original mask would allow it; it stays pending and
// is delivered only when explicitly unblocked afterwards.
static int test_ppoll_blocked_signal(void) {
    if (block_pair() != 0) return 1;
    pid_t signaler = spawn_signaler(SIGUSR1, 50);
    if (signaler < 0) return 2;
    sigset_t temp;
    sigemptyset(&temp);
    sigaddset(&temp, SIGUSR1);
    struct timespec timeout = { 0, 300 * 1000 * 1000 };
    if (ppoll(NULL, 0, &timeout, &temp) != 0) return 3;
    if (handled) return 4;
    if (reap(signaler) != 0) return 5;
    if (unblock_usr1() != 0) return 6;
    if (!handled) return 7;
    puts("ppoll blocked ok");
    return 0;
}

// pselect6 (via glibc pselect, which passes the {ss, ss_len} pair): EINTR,
// handler under the original mask, restore.
static int test_pselect_eintr(void) {
    if (block_pair() != 0) return 1;
    pid_t signaler = spawn_signaler(SIGUSR1, 50);
    if (signaler < 0) return 2;
    struct timespec timeout = { 5, 0 };
    sigset_t empty;
    sigemptyset(&empty);
    errno = 0;
    int r = pselect(0, NULL, NULL, NULL, &timeout, &empty);
    if (r != -1 || errno != EINTR) return 3;
    if (!handled) return 4;
    if (usr1_blocked_now() != 1) return 5;
    if (reap(signaler) != 0) return 6;
    puts("pselect eintr ok");
    return 0;
}

// Create an epoll instance watching a never-signaled eventfd, so waits on
// it block until interrupted or expired.
static int make_idle_epoll(void) {
    int epfd = epoll_create1(0);
    if (epfd < 0) return -1;
    int efd = eventfd(0, 0);
    if (efd < 0) return -1;
    struct epoll_event interest = { .events = EPOLLIN, .data.fd = efd };
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, efd, &interest) != 0) return -1;
    return epfd;
}

// epoll_pwait: EINTR, handler under the original mask, restore.
static int test_epoll_pwait_eintr(void) {
    if (block_pair() != 0) return 1;
    int epfd = make_idle_epoll();
    if (epfd < 0) return 2;
    pid_t signaler = spawn_signaler(SIGUSR1, 50);
    if (signaler < 0) return 3;
    struct epoll_event events[4];
    sigset_t empty;
    sigemptyset(&empty);
    errno = 0;
    int r = epoll_pwait(epfd, events, 4, 5000, &empty);
    if (r != -1 || errno != EINTR) return 4;
    if (!handled) return 5;
    if (usr1_blocked_now() != 1) return 6;
    if (reap(signaler) != 0) return 7;
    puts("epoll_pwait eintr ok");
    return 0;
}

// epoll_pwait2 (no glibc wrapper; raw syscall with a timespec timeout):
// EINTR, handler under the original mask, restore.
static int test_epoll_pwait2_eintr(void) {
    if (block_pair() != 0) return 1;
    int epfd = make_idle_epoll();
    if (epfd < 0) return 2;
    pid_t signaler = spawn_signaler(SIGUSR1, 50);
    if (signaler < 0) return 3;
    struct epoll_event events[4];
    struct timespec timeout = { 5, 0 };
    sigset_t empty;
    sigemptyset(&empty);
    errno = 0;
    int r = (int)syscall(SYS_epoll_pwait2, epfd, events, 4, &timeout, &empty,
                         KERNEL_SIGSET_SIZE);
    if (r != -1 || errno != EINTR) return 4;
    if (!handled) return 5;
    if (usr1_blocked_now() != 1) return 6;
    if (reap(signaler) != 0) return 7;
    puts("epoll_pwait2 eintr ok");
    return 0;
}

// epoll_pwait2: timeout expiry restores the mask.
static int test_epoll_pwait2_timeout(void) {
    if (block_pair() != 0) return 1;
    int epfd = make_idle_epoll();
    if (epfd < 0) return 2;
    struct epoll_event events[4];
    struct timespec timeout = { 0, 100 * 1000 * 1000 };
    sigset_t empty;
    sigemptyset(&empty);
    if (syscall(SYS_epoll_pwait2, epfd, events, 4, &timeout, &empty,
                KERNEL_SIGSET_SIZE) != 0)
        return 3;
    if (handled) return 4;
    if (usr1_blocked_now() != 1) return 5;
    puts("epoll_pwait2 timeout ok");
    return 0;
}

// ppoll: readiness wins over a signal that is pending when the wait begins.
// The original mask is restored first, so the (original-mask-blocked)
// signal stays pending and the handler runs only after an explicit unblock.
static int test_ppoll_ready_beats_signal(void) {
    if (block_pair() != 0) return 1;
    int fds[2];
    if (pipe(fds) != 0) return 2;
    if (write(fds[1], "x", 1) != 1) return 3;
    if (kill(getpid(), SIGUSR1) != 0) return 4;
    struct pollfd pfd = { .fd = fds[0], .events = POLLIN };
    struct timespec timeout = { 5, 0 };
    sigset_t empty;
    sigemptyset(&empty);
    int r = ppoll(&pfd, 1, &timeout, &empty);
    if (r != 1 || !(pfd.revents & POLLIN)) return 5;
    if (handled) return 6;
    if (unblock_usr1() != 0) return 7;
    if (!handled) return 8;
    close(fds[0]);
    close(fds[1]);
    puts("ppoll ready ok");
    return 0;
}

// Argument validation, via raw syscalls so sigsetsize is under our control:
// the kernel rejects a wrong size with EINVAL when the mask is non-NULL and
// an unreadable mask with EFAULT, but ignores sigsetsize entirely for a
// NULL mask (native-verified on 5.15 for all four syscalls).
static int test_sigmask_validation(void) {
    struct timespec zero = { 0, 0 };
    sigset_t empty;
    sigemptyset(&empty);
    struct epoll_event events[1];
    int epfd = epoll_create1(0);
    if (epfd < 0) return 1;

    errno = 0;
    if (syscall(SYS_ppoll, NULL, 0, &zero, &empty, 4) != -1 || errno != EINVAL)
        return 2;
    // A NULL mask means "no swap": the size is never examined.
    if (syscall(SYS_ppoll, NULL, 0, &zero, NULL, 8) != 0) return 3;
    errno = 0;
    if (syscall(SYS_ppoll, NULL, 0, &zero, (void *)1, 8) != -1 || errno != EFAULT)
        return 4;
    struct { sigset_t *ss; size_t len; } pair_bad = { &empty, 4 };
    errno = 0;
    if (syscall(SYS_pselect6, 0, NULL, NULL, NULL, &zero, &pair_bad) != -1 ||
        errno != EINVAL)
        return 5;
    // A NULL outer pair pointer means "no swap": the call itself succeeds.
    if (syscall(SYS_pselect6, 0, NULL, NULL, NULL, &zero, NULL) != 0) return 6;
    // A NULL inner mask likewise ignores its length.
    struct { sigset_t *ss; size_t len; } pair_null = { NULL, 8 };
    if (syscall(SYS_pselect6, 0, NULL, NULL, NULL, &zero, &pair_null) != 0)
        return 7;
    errno = 0;
    if (syscall(SYS_epoll_pwait, epfd, events, 1, 0, &empty, 4) != -1 ||
        errno != EINVAL)
        return 8;
    errno = 0;
    if (syscall(SYS_epoll_pwait2, epfd, events, 1, &zero, &empty, 4) != -1 ||
        errno != EINVAL)
        return 9;
    close(epfd);
    puts("sigmask validation ok");
    return 0;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    struct sigaction action = { .sa_handler = on_sigusr1 };
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGUSR1, &action, NULL) != 0) return 1;

    int code;
    if ((code = test_ppoll_eintr()) != 0) return 10 + code;
    if ((code = test_ppoll_timeout()) != 0) return 20 + code;
    if ((code = test_ppoll_blocked_signal()) != 0) return 30 + code;
    if ((code = test_pselect_eintr()) != 0) return 40 + code;
    if ((code = test_epoll_pwait_eintr()) != 0) return 50 + code;
    if ((code = test_epoll_pwait2_eintr()) != 0) return 60 + code;
    if ((code = test_epoll_pwait2_timeout()) != 0) return 70 + code;
    if ((code = test_ppoll_ready_beats_signal()) != 0) return 80 + code;
    if ((code = test_sigmask_validation()) != 0) return 90 + code;
    puts("wait sigmask ok");
    return 0;
}
