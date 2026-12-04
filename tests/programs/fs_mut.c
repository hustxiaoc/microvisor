// Stage 5 fixture: the mutating file surface (chmod/chown/truncate/rename/
// symlink/fsync/statx) through the Gofer, plus lstat/readlink follow
// semantics. Runs against a --root sandbox; the test verifies the end state
// on the host side of the same root. Exit code 0 + "fsmut ok" = all passed.

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1 << 0)
#endif

static int xrenameat2(const char *old, const char *new, unsigned flags) {
    return syscall(SYS_renameat2, AT_FDCWD, old, AT_FDCWD, new, flags);
}

static int mode_of(const char *p) {
    struct stat st;
    if (stat(p, &st) != 0) return -1;
    return st.st_mode & 0777;
}

int main(void) {
    umask(0);

    // Create + chmod family.
    int fd = open("f", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0 || write(fd, "hello", 5) != 5) return 1;
    if ((fcntl(fd, F_GETFL) & O_ACCMODE) != O_WRONLY) return 39;
    if (close(fd) != 0) return 2;
    if (chmod("f", 0600) != 0) return 3;
    if (mode_of("f") != 0600) return 4;
    if (fchmodat(AT_FDCWD, "f", 0640, 0) != 0) return 5;
    if (mode_of("f") != 0640) return 6;
    fd = open("f", O_RDONLY);
    if (fd < 0) return 7;
    if ((fcntl(fd, F_GETFL) & O_ACCMODE) != O_RDONLY) return 40;
    if (fchmod(fd, 0600) != 0) return 8;
    if (close(fd) != 0) return 9;
    if (mode_of("f") != 0600) return 10;
    // uid/gid roundtrip to self.
    if (chown("f", getuid(), getgid()) != 0) return 11;

    // Symlink: lstat sees the link, stat follows it (target missing -> ENOENT).
    if (symlink("target", "lnk") != 0) return 12;
    struct stat st;
    if (lstat("lnk", &st) != 0 || !S_ISLNK(st.st_mode)) return 13;
    char buf[64];
    ssize_t n = readlink("lnk", buf, sizeof buf - 1);
    if (n < 0) return 14;
    buf[n] = 0;
    if (strcmp(buf, "target") != 0) return 15;
    errno = 0;
    if (stat("lnk", &st) != -1 || errno != ENOENT) return 16;
    errno = 0;
    if (readlink("f", buf, sizeof buf) != -1 || errno != EINVAL) return 17;

    // rename family + RENAME_NOREPLACE.
    if (rename("f", "g") != 0) return 18;
    if (access("f", F_OK) != -1) return 19;
    if (xrenameat2("g", "h", RENAME_NOREPLACE) != 0) return 20;
    fd = open("exists", O_CREAT | O_WRONLY, 0644);
    if (fd < 0) return 21;
    close(fd);
    errno = 0;
    if (xrenameat2("h", "exists", RENAME_NOREPLACE) != -1 || errno != EEXIST) return 22;

    // truncate family.
    if (truncate("h", 2) != 0) return 23;
    if (stat("h", &st) != 0 || st.st_size != 2) return 24;
    fd = open("h", O_WRONLY);
    if (fd < 0) return 25;
    if (ftruncate(fd, 5) != 0) return 26;
    if (fsync(fd) != 0) return 27; // fid-based sync through the Gofer
    if (close(fd) != 0) return 28;
    if (stat("h", &st) != 0 || st.st_size != 5) return 29;

    // statx: path form and AT_EMPTY_PATH fd form.
    struct statx sx;
    if (statx(AT_FDCWD, "h", 0, STATX_BASIC_STATS, &sx) != 0) return 30;
    if (sx.stx_size != 5) return 31;
    if ((sx.stx_mode & S_IFMT) != S_IFREG) return 32;
    if (sx.stx_nlink != 1) return 33;
    if (!(sx.stx_mask & STATX_SIZE)) return 34;
    fd = open("h", O_RDONLY);
    if (fd < 0) return 35;
    if (statx(fd, "", AT_EMPTY_PATH, STATX_BASIC_STATS, &sx) != 0) return 36;
    struct statfs path_fs;
    struct statfs fd_fs;
    if (statfs("h", &path_fs) != 0) return 41;
    if (fstatfs(fd, &fd_fs) != 0) return 42;
    if (path_fs.f_type != fd_fs.f_type) return 43;
    if (path_fs.f_bsize <= 0 || path_fs.f_blocks == 0) return 44;
    if (close(fd) != 0) return 37;
    if (sx.stx_size != 5) return 38;
    errno = 0;
    if (statfs("missing", &path_fs) != -1 || errno != ENOENT) return 45;

    puts("fsmut ok");
    return 0;
}
