// Stage 4 fixture: virtual signal delivery through the trampoline.
//   - installs a SIGUSR1 handler, raises it, verifies the handler ran
//     (with SA_SIGINFO args) and execution resumed with kill's success;
//   - verifies rt_sigpending under a blocked mask;
//   - verifies SA_RESETHAND (one-shot) delivery.
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static volatile sig_atomic_t handler_runs = 0;
static volatile sig_atomic_t last_signo = 0;
static volatile sig_atomic_t saw_siginfo = 0;

static void handler(int signo, siginfo_t *si, void *uctx) {
    (void)uctx;
    handler_runs++;
    last_signo = signo;
    saw_siginfo = si && si->si_signo == signo && si->si_pid == getpid();
}

static void install(int signo, int extra_flags) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = handler;
    sa.sa_flags = SA_SIGINFO | extra_flags;
    sigemptyset(&sa.sa_mask);
    sigaction(signo, &sa, NULL);
}

int main(void) {
    int failures = 0;

    install(SIGUSR1, 0);
    if (kill(getpid(), SIGUSR1) != 0) { perror("kill"); failures++; }
    // Delivery rides a syscall answer; allow for deferred delivery.
    for (int i = 0; i < 50 && handler_runs == 0; i++) usleep(10 * 1000);
    if (handler_runs != 1 || last_signo != SIGUSR1 || !saw_siginfo) {
        printf("FAIL: handler runs=%d signo=%d siginfo=%d\n", handler_runs, last_signo, saw_siginfo);
        failures++;
    } else {
        printf("handler ran with siginfo\n");
    }

    // Block SIGUSR2, raise it, expect it pending (not delivered).
    sigset_t block, pending;
    sigemptyset(&block);
    sigaddset(&block, SIGUSR2);
    install(SIGUSR2, 0);
    sigprocmask(SIG_BLOCK, &block, NULL);
    kill(getpid(), SIGUSR2);
    usleep(50 * 1000);
    if (handler_runs != 1) { printf("FAIL: blocked SIGUSR2 delivered early\n"); failures++; }
    sigpending(&pending);
    if (!sigismember(&pending, SIGUSR2)) { printf("FAIL: SIGUSR2 not pending\n"); failures++; }
    if (sigprocmask(SIG_UNBLOCK, &block, NULL) != 0) { perror("unblock"); failures++; }
    for (int i = 0; i < 50 && handler_runs == 1; i++) usleep(10 * 1000);
    if (handler_runs != 2) { printf("FAIL: SIGUSR2 not delivered after unblock\n"); failures++; }

    // SA_RESETHAND: the handler fires once, then the disposition resets.
    install(SIGTERM, SA_RESETHAND);
    kill(getpid(), SIGTERM);
    for (int i = 0; i < 50 && handler_runs == 2; i++) usleep(10 * 1000);
    if (handler_runs != 3) { printf("FAIL: SA_RESETHAND first delivery missing\n"); failures++; }
    struct sigaction current;
    if (sigaction(SIGTERM, NULL, &current) != 0 || current.sa_handler != SIG_DFL) {
        printf("FAIL: SA_RESETHAND did not reset the disposition\n");
        failures++;
    }

    printf(failures ? "signals FAILED (%d)\n" : "signals ok\n", failures);
    return failures ? 1 : 0;
}
