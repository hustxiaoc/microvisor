// Stage 20 external exec: verify this process joined the existing virtual
// kernel rather than a second sandbox with the same host root directory.
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int check_proc_pids(void) {
    DIR *directory = opendir("/proc");
    if (!directory) {
        perror("opendir /proc");
        return 1;
    }
    int saw_init = 0;
    int saw_self = 0;
    int saw_zero = 0;
    struct dirent *entry;
    while ((entry = readdir(directory)) != NULL) {
        saw_init |= strcmp(entry->d_name, "1") == 0;
        saw_self |= strcmp(entry->d_name, "2") == 0;
        saw_zero |= strcmp(entry->d_name, "0") == 0;
    }
    closedir(directory);
    if (!saw_init || !saw_self || saw_zero) {
        fprintf(stderr, "managed proc pids init=%d self=%d zero=%d\n",
                saw_init, saw_self, saw_zero);
        return 2;
    }
    errno = 0;
    FILE *internal = fopen("/proc/0/status", "r");
    if (internal || errno != ENOENT) {
        fprintf(stderr, "managed /proc/0 visible file=%p errno=%d\n",
                (void *)internal, errno);
        if (internal) fclose(internal);
        return 3;
    }
    return 0;
}

int main(void) {
    char hostname[64] = {0};
    char marker[64] = {0};
    FILE *file = fopen("/shared/marker", "r");
    if (gethostname(hostname, sizeof(hostname)) != 0 || !file ||
        !fgets(marker, sizeof(marker), file)) {
        perror("managed exec state");
        if (file) fclose(file);
        return 1;
    }
    fclose(file);
    if (getpid() != 2 || getppid() != 0 ||
        strcmp(hostname, "managed-shared") != 0 ||
        strcmp(marker, "same-kernel\n") != 0) {
        fprintf(stderr,
                "managed exec mismatch pid=%d ppid=%d host=%s marker=%s\n",
                getpid(), getppid(), hostname, marker);
        return 2;
    }
    int proc_result = check_proc_pids();
    if (proc_result != 0) return 2 + proc_result;
    puts("managed exec shared kernel ok");
    return 0;
}
