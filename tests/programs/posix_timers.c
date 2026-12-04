// POSIX timer fixture: direct signal notification and glibc's SIGEV_THREAD
// helper path used by applications such as Vim for timeout callbacks.

#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static atomic_int callback_count;

static void timer_callback(union sigval value) {
    if (value.sival_int == 0x1234) {
        atomic_fetch_add_explicit(&callback_count, 1, memory_order_release);
    }
}

int main(void) {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    if (sigprocmask(SIG_BLOCK, &set, NULL) != 0) return 1;

    struct sigevent signal_event;
    memset(&signal_event, 0, sizeof(signal_event));
    signal_event.sigev_notify = SIGEV_SIGNAL;
    signal_event.sigev_signo = SIGUSR1;
    signal_event.sigev_value.sival_int = 0x5678;

    timer_t signal_timer;
    if (timer_create(CLOCK_MONOTONIC, &signal_event, &signal_timer) != 0) return 2;

    struct itimerspec disarmed;
    if (timer_gettime(signal_timer, &disarmed) != 0 ||
        disarmed.it_value.tv_sec != 0 || disarmed.it_value.tv_nsec != 0) return 3;

    struct itimerspec arm = {
        .it_value = {.tv_nsec = 20 * 1000 * 1000},
    };
    if (timer_settime(signal_timer, 0, &arm, NULL) != 0) return 4;

    siginfo_t info;
    memset(&info, 0, sizeof(info));
    struct timespec timeout = {.tv_sec = 1};
    if (sigtimedwait(&set, &info, &timeout) != SIGUSR1) return 5;
    if (info.si_code != SI_TIMER || info.si_value.sival_int != 0x5678) return 6;
    if (timer_getoverrun(signal_timer) < 0) return 7;
    if (timer_delete(signal_timer) != 0) return 8;

    struct sigevent thread_event;
    memset(&thread_event, 0, sizeof(thread_event));
    thread_event.sigev_notify = SIGEV_THREAD;
    thread_event.sigev_notify_function = timer_callback;
    thread_event.sigev_value.sival_int = 0x1234;

    timer_t thread_timer;
    if (timer_create(CLOCK_MONOTONIC, &thread_event, &thread_timer) != 0) return 9;
    if (timer_settime(thread_timer, 0, &arm, NULL) != 0) return 10;

    for (int attempt = 0;
         attempt < 100 && atomic_load_explicit(&callback_count, memory_order_acquire) == 0;
         ++attempt) {
        struct timespec pause = {.tv_nsec = 10 * 1000 * 1000};
        nanosleep(&pause, NULL);
    }
    if (atomic_load_explicit(&callback_count, memory_order_acquire) != 1) return 11;
    if (timer_delete(thread_timer) != 0) return 12;

    errno = 0;
    if (timer_gettime(thread_timer, &disarmed) != -1 || errno != EINVAL) return 13;

    puts("posix timers ok");
    return 0;
}
