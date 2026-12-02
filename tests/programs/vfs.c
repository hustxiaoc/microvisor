// Stage 8 fixture: component-wise path resolution matches native Linux.
//
// The test prepares a directory tree and runs this fixture both natively
// (cwd = the tree) and in the sandbox (--root = the tree); outputs must
// match. Checks:
//  1. `link/..` resolves against the link's TARGET (dir/sub -> dir), not
//     against the link's location (the Stage 2 string-normalization bug);
//  2. a symlink chain a -> b -> c -> file resolves;
//  3. a self-referencing symlink fails ELOOP;
//  4. `..` after a symlinked directory component lands in the right place.
// Exit code 0 + "vfs ok" means every check passed.

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int cat(const char *path, char *buf, size_t n) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -errno;
    ssize_t r = read(fd, buf, n - 1);
    close(fd);
    if (r < 0) return -errno;
    buf[r] = 0;
    return 0;
}

int main(void) {
    char buf[64];

    // 1. link -> dir/sub; link/../marker must be dir/marker ("in-dir").
    if (cat("link/../marker", buf, sizeof buf) != 0) return 1;
    if (strcmp(buf, "in-dir\n") != 0) return 2;

    // 2. Chain a -> b -> c -> file.
    if (cat("a", buf, sizeof buf) != 0) return 3;
    if (strcmp(buf, "chained\n") != 0) return 4;

    // 3. Self-loop fails ELOOP.
    errno = 0;
    if (open("selfloop", O_RDONLY) != -1 || errno != ELOOP) return 5;

    // 4. dir/link2 -> ../other; dir/link2/marker2 -> other/marker2.
    if (cat("dir/link2/marker2", buf, sizeof buf) != 0) return 6;
    if (strcmp(buf, "other\n") != 0) return 7;

    puts("vfs ok");
    return 0;
}
