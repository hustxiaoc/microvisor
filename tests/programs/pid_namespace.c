// Stage 19 fixture: Sentry-owned virtual process and thread IDs remain
// self-consistent across clone, wait, signals, process groups, and procfs.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile pid_t thread_pid;
static volatile pid_t thread_tid;

static int proc_has_pid(const char *wanted) {
    DIR *directory = opendir("/proc");
    if (!directory) return 0;
    int found = 0;
    struct dirent *entry;
    while ((entry = readdir(directory)) != NULL) {
        if (strcmp(entry->d_name, wanted) == 0) found = 1;
    }
    closedir(directory);
    return found;
}

static int read_proc_stat(pid_t expected_pid, pid_t expected_ppid,
                          pid_t expected_pgrp) {
    FILE *file = fopen("/proc/self/stat", "r");
    if (!file) return 0;
    int pid = -1;
    int ppid = -1;
    int pgrp = -1;
    char comm[64];
    char state = '?';
    int fields = fscanf(file, "%d %63s %c %d %d",
                        &pid, comm, &state, &ppid, &pgrp);
    fclose(file);
    return fields == 5 && pid == expected_pid && ppid == expected_ppid &&
           pgrp == expected_pgrp;
}

static void *record_thread_ids(void *unused) {
    (void)unused;
    thread_pid = getpid();
    thread_tid = (pid_t)syscall(SYS_gettid);
    return NULL;
}

int main(void) {
    int failures = 0;
    if (getpid() != 1 || getppid() != 0 || syscall(SYS_gettid) != 1) {
        fprintf(stderr, "init identity: pid=%d ppid=%d tid=%ld\n",
                getpid(), getppid(), syscall(SYS_gettid));
        failures++;
    }
    if (getpgrp() != 1 || getpgid(0) != 1 || getpgid(1) != 1) {
        perror("virtual process group");
        failures++;
    }
    if (!read_proc_stat(1, 0, 1) || !proc_has_pid("1")) {
        fprintf(stderr, "init procfs identity mismatch\n");
        failures++;
    }

    int ready[2];
    int release[2];
    if (pipe(ready) != 0 || pipe(release) != 0) return 2;
    pid_t child = fork();
    if (child < 0) {
        perror("fork");
        return 3;
    }
    if (child == 0) {
        char byte = 'x';
        int child_ok = getpid() == 2 && getppid() == 1 &&
                       syscall(SYS_gettid) == 2 &&
                       read_proc_stat(2, 1, 1) &&
                       kill(getpid(), 0) == 0;
        if (write(ready[1], &byte, 1) != 1) _exit(41);
        if (read(release[0], &byte, 1) != 1) _exit(42);
        _exit(child_ok ? 23 : 43);
    }
    if (child != 2) {
        fprintf(stderr, "fork returned virtual pid %d, expected 2\n", child);
        failures++;
    }
    char byte;
    if (read(ready[0], &byte, 1) != 1 || !proc_has_pid("2")) {
        fprintf(stderr, "child was not visible as /proc/2\n");
        failures++;
    }
    if (write(release[1], "x", 1) != 1) failures++;
    int status = 0;
    pid_t waited = wait4(child, &status, 0, NULL);
    if (waited != 2 || !WIFEXITED(status) || WEXITSTATUS(status) != 23) {
        fprintf(stderr, "wait4 returned pid=%d status=%x\n", waited, status);
        failures++;
    }
    errno = 0;
    if (kill(2, 0) != -1 || errno != ESRCH) {
        fprintf(stderr, "exited virtual pid remained signalable\n");
        failures++;
    }

    pthread_t thread;
    if (pthread_create(&thread, NULL, record_thread_ids, NULL) != 0 ||
        pthread_join(thread, NULL) != 0) {
        fprintf(stderr, "pthread lifecycle failed\n");
        failures++;
    } else if (thread_pid != 1 || thread_tid != 3) {
        fprintf(stderr, "thread identity: pid=%d tid=%d\n",
                thread_pid, thread_tid);
        failures++;
    }

    if (failures == 0) puts("pid namespace ok");
    return failures == 0 ? 0 : 1;
}
