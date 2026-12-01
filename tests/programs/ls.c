/* Stage 2 fixture: a minimal `ls`.
 *
 * Exercises openat(O_DIRECTORY) + getdents64 + close: lists the entries of
 * the named directory (default "/") one per line, skipping "." and ".." like
 * the real ls. Sorted with qsort so output is deterministic for tests.
 */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>

/* getdents64 has no glibc wrapper; call it directly (man 2 getdents64). */
struct linux_dirent64 {
    unsigned long long d_ino;
    long long d_off;
    unsigned short d_reclen;
    unsigned char d_type;
    char d_name[];
};

static int cmp(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

int main(int argc, char **argv) {
    const char *dir = argc > 1 ? argv[1] : "/";
    int fd = open(dir, O_RDONLY | O_DIRECTORY);
    if (fd < 0) {
        fprintf(stderr, "ls: %s: cannot open directory\n", dir);
        return 1;
    }

    char buf[16384];
    char *names[1024];
    int count = 0;
    for (;;) {
        long n = syscall(SYS_getdents64, fd, buf, sizeof buf);
        if (n < 0) {
            fprintf(stderr, "ls: getdents64 error\n");
            close(fd);
            return 1;
        }
        if (n == 0) break;
        for (long pos = 0; pos < n;) {
            struct linux_dirent64 *d = (struct linux_dirent64 *)(buf + pos);
            if (strcmp(d->d_name, ".") != 0 && strcmp(d->d_name, "..") != 0 && count < 1024) {
                names[count++] = strdup(d->d_name);
            }
            pos += d->d_reclen;
        }
    }
    close(fd);

    qsort(names, (size_t)count, sizeof names[0], cmp);
    for (int i = 0; i < count; i++) {
        printf("%s\n", names[i]);
    }
    return 0;
}
