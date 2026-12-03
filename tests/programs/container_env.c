// Stage 16 fixture: print the container identity observations as key=value
// lines so the Rust test can assert them exactly. Exercises: uname with
// --hostname/--domainname, the virtual workdir, the injected /etc/hostname,
// and sethostname's effect on uname + /proc/sys/kernel/hostname +
// /sys/kernel/hostname (one identity, three views).
#define _GNU_SOURCE
#include <stdio.h>
#include <sys/utsname.h>
#include <unistd.h>

static void print_file(const char *key, const char *path) {
    char buf[256] = {0};
    FILE *f = fopen(path, "r");
    if (!f) {
        printf("%s=<unreadable>\n", key);
        return;
    }
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    while (n > 0 && buf[n - 1] == '\n') buf[--n] = 0;
    printf("%s=%s\n", key, buf);
}

int main(void) {
    struct utsname u;
    if (uname(&u) != 0) return 1;
    printf("nodename=%s\n", u.nodename);
    printf("domainname=%s\n", u.domainname);
    char cwd[256];
    if (!getcwd(cwd, sizeof(cwd))) return 2;
    printf("cwd=%s\n", cwd);
    // The injected file carries the START hostname; like native, a later
    // sethostname does not rewrite it.
    print_file("etc_hostname", "/etc/hostname");
    if (sethostname("mutated", 7) != 0) return 3;
    if (uname(&u) != 0) return 4;
    printf("after=%s\n", u.nodename);
    print_file("proc_hostname", "/proc/sys/kernel/hostname");
    print_file("sys_hostname", "/sys/kernel/hostname");
    return 0;
}
