/* Stage 2 fixture: a minimal `cat`.
 *
 * Exercises the Stage 2 file path: openat (O_RDONLY), read loop (positioned
 * Gofer Tread), write to stdout, close, and the exit path. Prints the named
 * files' contents to stdout; exits 1 with a message on any open/read error,
 * like the real cat.
 */
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: cat FILE...\n");
        return 2;
    }
    char buf[8192];
    for (int i = 1; i < argc; i++) {
        int fd = open(argv[i], O_RDONLY);
        if (fd < 0) {
            fprintf(stderr, "cat: %s: cannot open\n", argv[i]);
            return 1;
        }
        for (;;) {
            ssize_t n = read(fd, buf, sizeof buf);
            if (n < 0) {
                fprintf(stderr, "cat: %s: read error\n", argv[i]);
                close(fd);
                return 1;
            }
            if (n == 0) break;
            for (ssize_t off = 0; off < n;) {
                ssize_t w = write(1, buf + off, (size_t)(n - off));
                if (w < 0) {
                    fprintf(stderr, "cat: write error\n");
                    close(fd);
                    return 1;
                }
                off += w;
            }
        }
        close(fd);
    }
    return 0;
}
