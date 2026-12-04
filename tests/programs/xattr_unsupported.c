// Read-only xattr fixture: Avisor deliberately models a filesystem without
// extended-attribute support until the 9P transport can carry xattrs.

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/xattr.h>
#include <unistd.h>

static int unsupported(ssize_t result) {
    return result == -1 && errno == EOPNOTSUPP;
}

int main(void) {
    const char *path = "/tmp/avisor-xattr-test";
    int fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd < 0) return 1;

    char value[16];
    errno = 0;
    if (!unsupported(getxattr(path, "user.test", value, sizeof(value)))) return 2;
    errno = 0;
    if (!unsupported(lgetxattr(path, "user.test", value, sizeof(value)))) return 3;
    errno = 0;
    if (!unsupported(fgetxattr(fd, "user.test", value, sizeof(value)))) return 4;
    errno = 0;
    if (!unsupported(listxattr(path, value, sizeof(value)))) return 5;
    errno = 0;
    if (!unsupported(llistxattr(path, value, sizeof(value)))) return 6;
    errno = 0;
    if (!unsupported(flistxattr(fd, value, sizeof(value)))) return 7;

    close(fd);
    unlink(path);
    puts("xattr unsupported ok");
    return 0;
}
