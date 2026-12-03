// Stage 16 fixture: the read-only root policy and masked paths.
// Run with: --read-only --tmpfs /tmp --mask /etc/motd
// Every check maps to one errno; the program exits non-zero at the first
// surprise so the Rust test only needs the exit code and the final line.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void) {
    // Creating in the root fails with EROFS (the mount policy, not ENOENT).
    int fd = open("/x", O_CREAT | O_WRONLY, 0644);
    if (fd >= 0 || errno != EROFS) {
        printf("FAIL: /x fd=%d errno=%d\n", fd, errno);
        return 1;
    }
    if (mkdir("/d", 0755) == 0 || errno != EROFS) {
        printf("FAIL: mkdir /d errno=%d\n", errno);
        return 2;
    }
    // An injected /etc file is readable but not writable.
    fd = open("/etc/hostname", O_WRONLY);
    if (fd >= 0 || errno != EROFS) {
        printf("FAIL: /etc/hostname O_WRONLY fd=%d errno=%d\n", fd, errno);
        return 3;
    }
    // The --tmpfs scratch mount stays writable.
    fd = open("/tmp/ok", O_CREAT | O_WRONLY, 0644);
    if (fd < 0) {
        printf("FAIL: /tmp/ok errno=%d\n", errno);
        return 4;
    }
    if (write(fd, "ok", 2) != 2) return 5;
    close(fd);
    // The masked file reads as empty and stats as a character device —
    // runc's /dev/null-over-the-file semantics.
    fd = open("/etc/motd", O_RDONLY);
    if (fd < 0) {
        printf("FAIL: masked open errno=%d\n", errno);
        return 6;
    }
    char buf[8];
    if (read(fd, buf, sizeof(buf)) != 0) {
        printf("FAIL: masked file not empty\n");
        return 7;
    }
    close(fd);
    struct stat st;
    if (stat("/etc/motd", &st) != 0 || !S_ISCHR(st.st_mode)) {
        printf("FAIL: masked stat mode=%o\n", st.st_mode);
        return 8;
    }
    printf("ro ok\n");
    return 0;
}
