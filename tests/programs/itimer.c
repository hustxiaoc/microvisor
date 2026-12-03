#define _GNU_SOURCE

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

static volatile sig_atomic_t alarm_seen;

static void handle_alarm(int signo) {
    if (signo == SIGALRM) {
        alarm_seen = 1;
    }
}

int main(void) {
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = handle_alarm;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGALRM, &action, NULL) != 0) {
        perror("sigaction");
        return 1;
    }

    struct itimerval timer = {
        .it_interval = {0, 0},
        .it_value = {0, 50000},
    };
    struct itimerval previous;
    if (setitimer(ITIMER_REAL, &timer, &previous) != 0) {
        perror("setitimer");
        return 2;
    }
    if (previous.it_value.tv_sec != 0 || previous.it_value.tv_usec != 0) {
        fprintf(stderr, "unexpected previous timer\n");
        return 3;
    }

    struct itimerval current;
    if (getitimer(ITIMER_REAL, &current) != 0) {
        perror("getitimer armed");
        return 4;
    }
    if (current.it_value.tv_sec == 0 && current.it_value.tv_usec == 0) {
        fprintf(stderr, "armed timer reported as disarmed\n");
        return 5;
    }

    errno = 0;
    int rc = usleep(1000000);
    if (rc != -1 || errno != EINTR || !alarm_seen) {
        fprintf(stderr, "timer did not interrupt wait: rc=%d errno=%d seen=%d\n",
                rc, errno, alarm_seen);
        return 6;
    }

    if (getitimer(ITIMER_REAL, &current) != 0) {
        perror("getitimer expired");
        return 7;
    }
    if (current.it_value.tv_sec != 0 || current.it_value.tv_usec != 0) {
        fprintf(stderr, "one-shot timer remained armed\n");
        return 8;
    }

    puts("itimer ok");
    return 0;
}
