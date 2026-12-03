// Stage 5 fixture: the ioctl(2) per-fd dispatch framework.
//
// stdin is a pty slave (the test allocates it and sets 12x34); checks:
//  1. isatty(0) agrees the pty is a terminal;
//  2. TIOCGWINSZ reads back the harness-set size (CONTINUE to real tty);
//  3. tcgetattr/tcsetattr roundtrip against the real terminal;
//  4. pipes answer FIONREAD with the buffered count on either end;
//  5. regular files answer FIONREAD with size - position;
//  6. a pipe is not a tty: TIOCGWINSZ and unknown ioctls fail ENOTTY.
//  7. terminal foreground-process-group IDs use the virtual PID namespace
//     on both stdin and a duplicated tty descriptor.
// Exit code 0 + "ioctl ok" means every check passed.

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>

// Linux x86-64's direct TCGETS ABI is smaller than glibc's public termios:
// four flag words, one line byte, and 19 control characters (36 bytes).
struct kernel_termios {
    unsigned int c_iflag;
    unsigned int c_oflag;
    unsigned int c_cflag;
    unsigned int c_lflag;
    unsigned char c_line;
    unsigned char c_cc[19];
};

int main(void) {
    struct winsize ws;

    if (!isatty(0)) return 1;

    if (ioctl(0, TIOCGWINSZ, &ws) != 0) return 2;
    if (ws.ws_row != 12 || ws.ws_col != 34) return 3;

    struct termios t;
    if (tcgetattr(0, &t) != 0) return 4;
    tcflag_t saved = t.c_lflag;
    t.c_lflag &= ~(ICANON | ECHO);
    if (tcsetattr(0, TCSANOW, &t) != 0) return 5;
    struct termios t2;
    if (tcgetattr(0, &t2) != 0) return 6;
    if (t2.c_lflag & (ICANON | ECHO)) return 7;
    t2.c_lflag = saved;
    if (tcsetattr(0, TCSANOW, &t2) != 0) return 8;

    // Bash duplicates its terminal to fd 255 and issues raw terminal ioctls
    // there. Guard a kernel-sized TCGETS buffer so an oversized Sentry copy
    // is detected deterministically instead of corrupting a stack canary.
    if (dup2(0, 255) != 255) return 23;
    struct {
        struct kernel_termios term;
        unsigned char guard[24];
    } guarded;
    for (size_t i = 0; i < sizeof(guarded.guard); ++i) guarded.guard[i] = 0xa5;
    if (ioctl(255, TCGETS, &guarded.term) != 0) return 24;
    for (size_t i = 0; i < sizeof(guarded.guard); ++i) {
        if (guarded.guard[i] != 0xa5) return 25;
    }
    unsigned int raw_saved_lflag = guarded.term.c_lflag;
    guarded.term.c_lflag &= ~(ICANON | ECHO);
    if (ioctl(255, TCSETS, &guarded.term) != 0) return 26;
    if (ioctl(255, TCGETS, &guarded.term) != 0) return 27;
    if (guarded.term.c_lflag & (ICANON | ECHO)) return 28;
    guarded.term.c_lflag = raw_saved_lflag;
    if (ioctl(255, TCSETS, &guarded.term) != 0) return 29;

    pid_t process_group = getpgrp();
    if (process_group != 1) return 30;
    if (tcgetpgrp(0) != process_group) return 31;
    if (tcgetpgrp(255) != process_group) return 32;
    if (tcsetpgrp(0, process_group) != 0) return 33;
    if (tcsetpgrp(255, process_group) != 0) return 34;
    close(255);

    int p[2];
    if (pipe(p) != 0) return 9;
    int n = -1;
    if (ioctl(p[0], FIONREAD, &n) != 0 || n != 0) return 10;
    if (write(p[1], "hello", 5) != 5) return 11;
    n = -1;
    if (ioctl(p[1], FIONREAD, &n) != 0 || n != 5) return 12;
    n = -1;
    if (ioctl(p[0], FIONREAD, &n) != 0 || n != 5) return 13;
    char buf[5];
    if (read(p[0], buf, 5) != 5) return 14;
    close(p[0]);
    close(p[1]);

    int f = open("/etc/hostname", O_RDONLY);
    if (f < 0) return 15;
    struct stat st;
    if (fstat(f, &st) != 0) return 16;
    n = -1;
    if (ioctl(f, FIONREAD, &n) != 0) return 17;
    if (n != st.st_size) return 18;
    close(f);

    if (pipe(p) != 0) return 19;
    if (isatty(p[0]) != 0) return 20;
    errno = 0;
    if (ioctl(p[0], TIOCGWINSZ, &ws) != -1 || errno != ENOTTY) return 21;
    errno = 0;
    if (ioctl(0, 0x1234, 0) != -1 || errno != ENOTTY) return 22;
    close(p[0]);
    close(p[1]);

    puts("ioctl ok");
    return 0;
}
