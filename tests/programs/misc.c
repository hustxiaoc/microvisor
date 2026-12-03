// Stage 5 fixture: the misc syscall sweep — uname, sysinfo, rlimits, prctl,
// sched_*, capabilities, priority, credentials, select, readv, pread/pwrite,
// mremap, memfd_create, /dev/null, /dev/zero, and the by-design refusals.
// Exit code 0 + "misc ok" means every check passed; each failure has its
// own nonzero code.

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/time.h>
#include <sys/mount.h>
#include <sys/uio.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <linux/capability.h>

int main(void) {
    // 1. uname: the sandbox's virtual identity.
    struct utsname un;
    if (uname(&un) != 0) return 1;
    if (strcmp(un.sysname, "avisor") != 0) return 2;
    if (strcmp(un.machine, "x86_64") != 0) return 3;

    // 2. sysinfo: virtual uptime, host-derived memory.
    struct sysinfo si;
    if (sysinfo(&si) != 0) return 4;
    if (si.totalram == 0 || si.mem_unit != 1) return 5;
    if (si.procs < 1) return 6;

    // 3. rlimits: the stored fiction round-trips.
    struct rlimit64 rl;
    if (prlimit64(0, RLIMIT_NOFILE, NULL, &rl) != 0) return 7;
    if (rl.rlim_cur != 1024) return 8;
    struct rlimit64 nl = {512, 1024};
    if (prlimit64(0, RLIMIT_NOFILE, &nl, NULL) != 0) return 9;
    struct rlimit rl32;
    if (getrlimit(RLIMIT_NOFILE, &rl32) != 0 || rl32.rlim_cur != 512) return 10;
    struct rlimit bad = {2048, 1024};
    if (setrlimit(RLIMIT_NOFILE, &bad) != -1 || errno != EINVAL) return 11;

    // 4. prctl: name roundtrip, seccomp mode, dumpable, and the per-thread
    // keep-capabilities flag used by privilege-aware network tools.
    if (prctl(PR_SET_NAME, "misc-test", 0, 0, 0) != 0) return 12;
    char name[16] = {0};
    if (prctl(PR_GET_NAME, name, 0, 0, 0) != 0) return 13;
    if (strcmp(name, "misc-test") != 0) return 14;
    if (prctl(PR_GET_SECCOMP, 0, 0, 0, 0) != 2) return 15;
    if (prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 1) return 16;
    if (prctl(PR_GET_KEEPCAPS, 0, 0, 0, 0) != 0) return 73;
    if (prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0) return 74;
    if (prctl(PR_GET_KEEPCAPS, 0, 0, 0, 0) != 1) return 75;
    if (prctl(PR_SET_KEEPCAPS, 2, 0, 0, 0) != -1 || errno != EINVAL) return 76;
    if (prctl(PR_SET_KEEPCAPS, 0, 0, 0, 0) != 0) return 77;
    if (prctl(PR_GET_KEEPCAPS, 0, 0, 0, 0) != 0) return 78;

    // 5. sched: affinity reports online CPUs; policy is SCHED_OTHER.
    cpu_set_t set;
    // The glibc wrapper returns 0/-1 (not the kernel's byte count).
    if (sched_getaffinity(0, sizeof set, &set) != 0) return 17;
    if (!CPU_ISSET(0, &set) || CPU_COUNT(&set) < 1) return 17;
    if (sched_getscheduler(0) != SCHED_OTHER) return 18;
    struct sched_param sp;
    if (sched_getparam(0, &sp) != 0 || sp.sched_priority != 0) return 19;
    sp.sched_priority = 5;
    if (sched_setparam(0, &sp) != -1 || errno != EINVAL) return 20;
    sp.sched_priority = 0;
    if (sched_setparam(0, &sp) != 0) return 21;

    // 6. capabilities (Stage 17): the guest is root, so capget reports the
    // full set effective+permitted (inheritable stays empty), and capset is
    // accepted for root. (glibc has no capget wrapper; syscall directly.)
    struct __user_cap_header_struct hdr = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct data[2];
    memset(data, 0xff, sizeof data);
    if (syscall(SYS_capget, &hdr, data) != 0) return 22;
    if (data[0].effective != 0xffffffffu || data[0].permitted != 0xffffffffu) return 23;
    if (data[0].inheritable) return 23;
    if (data[1].effective != 0x1ffu || data[1].permitted != 0x1ffu) return 24;
    if (data[1].inheritable) return 24;
    data[0].effective = 1;
    if (syscall(SYS_capset, &hdr, data) != 0) return 25;
    memset(data, 0, sizeof data);
    if (syscall(SYS_capset, &hdr, data) != 0) return 26;

    // 7. getcpu / priority.
    unsigned cpu = 99, node = 99;
    if (syscall(SYS_getcpu, &cpu, &node, NULL) != 0) return 27;
    if (cpu != 0 || node != 0) return 28;
    if (getpriority(PRIO_PROCESS, 0) != 0) return 29;
    if (setpriority(PRIO_PROCESS, 0, 25) != -1 || errno != EINVAL) return 30;
    if (setpriority(PRIO_PROCESS, 0, 0) != 0) return 31;

    // 8. credentials (Stage 17): the guest is root — its own ids are 0 and
    // set*id to them succeeds. (The full set*id semantics live in the
    // Stage 17 creds fixture.)
    if (getuid() != 0 || getgid() != 0) return 32;
    if (setuid(getuid()) != 0) return 33;
    if (setuid(0) != 0) return 34;
    if (setgid(getgid()) != 0) return 34;

    // 9. select: readiness and timeout.
    int p[2];
    if (pipe(p) != 0) return 35;
    if (write(p[1], "abcdef", 6) != 6) return 36;
    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(p[0], &rf);
    struct timeval tv = {0, 0};
    if (select(p[0] + 1, &rf, NULL, NULL, &tv) != 1) return 37;
    if (!FD_ISSET(p[0], &rf)) return 38;
    char six[6];
    if (read(p[0], six, 6) != 6) return 39; // drain; select must time out now
    FD_ZERO(&rf);
    FD_SET(p[0], &rf);
    tv.tv_sec = 0;
    tv.tv_usec = 50000; // 50ms
    if (select(p[0] + 1, &rf, NULL, NULL, &tv) != 0) return 40;

    // 10. readv on a pipe.
    if (write(p[1], "abcdef", 6) != 6) return 41;
    char b1[3] = {0}, b2[3] = {0};
    struct iovec iov[2] = {{b1, 3}, {b2, 3}};
    if (readv(p[0], iov, 2) != 6) return 42;
    if (memcmp(b1, "abc", 3) || memcmp(b2, "def", 3)) return 43;
    close(p[0]);
    close(p[1]);

    // 11. pread/pwrite leave the file cursor alone.
    int f = open("miscfile", O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (f < 0) return 44;
    if (pwrite(f, "0123456789", 10, 0) != 10) return 45;
    if (pwrite(f, "XY", 2, 4) != 2) return 46;
    char buf[10] = {0};
    if (pread(f, buf, 10, 0) != 10) return 47;
    if (memcmp(buf, "0123XY6789", 10) != 0) return 48;
    if (lseek(f, 0, SEEK_CUR) != 0) return 49;
    close(f);
    unlink("miscfile");

    // 12. mremap grows (moving if needed) and preserves contents.
    char *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) return 50;
    strcpy(m, "keepme");
    char *m2 = mremap(m, 4096, 4 * 4096, MREMAP_MAYMOVE);
    if (m2 == MAP_FAILED) return 51;
    if (strcmp(m2, "keepme") != 0) return 52;
    m2[3 * 4096] = 'x'; // the new tail must be mapped
    if (munmap(m2, 4 * 4096) != 0) return 53;

    // 13. memfd_create: an anonymous writable file.
    int mf = memfd_create("t", MFD_CLOEXEC);
    if (mf < 0) return 54;
    if (write(mf, "hello", 5) != 5) return 55;
    if (ftruncate(mf, 8) != 0) return 56;
    if (lseek(mf, 0, SEEK_SET) != 0) return 57;
    char mb[8] = {0};
    if (read(mf, mb, 8) != 8) return 58;
    if (memcmp(mb, "hello\0\0\0", 8) != 0) return 59;
    struct stat mst;
    if (fstat(mf, &mst) != 0 || mst.st_size != 8) return 60;
    close(mf);

    // 14. /dev/null and /dev/zero.
    int dn = open("/dev/null", O_WRONLY);
    if (dn < 0) return 61;
    if (write(dn, "x", 1) != 1) return 62;
    close(dn);
    dn = open("/dev/null", O_RDONLY);
    if (dn < 0 || read(dn, buf, 1) != 0) return 63;
    close(dn);
    int dz = open("/dev/zero", O_RDONLY);
    if (dz < 0) return 64;
    memset(buf, 1, 8);
    if (read(dz, buf, 8) != 8) return 65;
    for (int i = 0; i < 8; i++)
        if (buf[i] != 0) return 66;
    close(dz);

    // 15. tmpfs is virtualized (Stage 8): mount, write, EBUSY while a file
    // is open, umount after close; other fs types are ENODEV; unshare stays
    // ENOSYS by design.
    mkdir("/tmp", 0777);
    if (mount("none", "/tmp", "tmpfs", 0, NULL) != 0) return 67;
    int tf = open("/tmp/stage8", O_CREAT | O_WRONLY, 0644);
    if (tf < 0 || write(tf, "x", 1) != 1) return 68;
    if (umount2("/tmp", 0) != -1 || errno != EBUSY) return 69; // open fd
    close(tf);
    if (umount2("/tmp", 0) != 0) return 70; // closed: detaches
    if (mount("none", "/tmp", "proc", 0, NULL) != -1 || errno != ENODEV) return 71;
    if (unshare(CLONE_NEWNS) != -1 || errno != ENOSYS) return 72;

    puts("misc ok");
    return 0;
}
