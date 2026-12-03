// Stage 17 fixture: the virtual rootless-container credentials.
//
// Default mode asserts the full model: ids are 0, getpwuid resolves (the
// "I have no name!" fix), file ownership translates to 0:0, chown follows
// the rootless mapping rules, and set*id follows man-2 semantics including
// the one-way privilege drop. `print-uid` mode just prints the ids (used
// by the --user test).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fsuid.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "print-uid") == 0) {
        printf("uid=%d gid=%d home=%s\n", getuid(), getgid(), getenv("HOME") ?: "<unset>");
        return 0;
    }

    // 1. The rootless presentation: every id is 0.
    if (getuid() != 0 || geteuid() != 0 || getgid() != 0 || getegid() != 0) return 1;
    uid_t r, e, s;
    if (getresuid(&r, &e, &s) != 0 || r != 0 || e != 0 || s != 0) return 2;
    gid_t groups[8];
    int n = getgroups(8, groups);
    if (n != 1 || groups[0] != 0) return 3;

    // 2. getpwuid(0) resolves against the rootfs /etc/passwd — the exact
    //    lookup bash's \u prompt makes ("I have no name!" when it fails).
    struct passwd *pw = getpwuid(getuid());
    if (!pw || strcmp(pw->pw_name, "root") != 0) return 4;
    // HOME is derived from the container's passwd entry (root:/root), not
    // inherited from the host — `cd ~` must work inside the container.
    if (!getenv("HOME") || strcmp(getenv("HOME"), "/root") != 0) return 16;

    // 3. Ownership translation: a file the (real, unprivileged) host user
    //    owns appears as 0:0 in the guest.
    int fd = open("/f", O_CREAT | O_WRONLY, 0644);
    if (fd < 0) return 5;
    close(fd);
    struct stat st;
    if (stat("/f", &st) != 0 || st.st_uid != 0 || st.st_gid != 0) return 6;

    // 4. chown, rootless rules: virtual 0 works (it maps to the real user);
    //    an unmapped uid is EPERM, like rootless podman.
    if (chown("/f", 0, 0) != 0) return 7;
    if (chown("/f", 1000, -1) != -1 || errno != EPERM) return 8;

    // 5. setfsuid always succeeds and returns the PREVIOUS fsuid.
    if (setfsuid(1000) != 0) return 9;
    if (setfsuid(0) != 1000) return 10;

    // 6. The one-way drop: root may setresuid anywhere; afterwards the
    //    saved ids are gone and setuid(0) is EPERM (man 2 setuid).
    if (setresgid(1000, 1000, 1000) != 0) return 11;
    if (setresuid(1000, 1000, 1000) != 0) return 12;
    if (getuid() != 1000 || geteuid() != 1000) return 13;
    if (setuid(0) != -1 || errno != EPERM) return 14;
    // Non-root now: the supplementary group list is still ours to read.
    if (getgroups(8, groups) != 1) return 15;

    printf("creds ok\n");
    return 0;
}
