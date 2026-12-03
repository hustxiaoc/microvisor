// Stage 20 managed TTY exec: verify that a cross-session process receives a
// real controlling terminal and the interactive defaults supplied by Avisor.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/uio.h>
#include <termios.h>
#include <unistd.h>

int main(void) {
    const char *term = getenv("TERM");
    const char *prompt = getenv("PS1");
    if (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO) ||
        !term || strcmp(term, "xterm-256color") != 0 ||
        !prompt || strcmp(prompt, "# ") != 0) {
        fprintf(stderr, "managed tty invalid term=%s prompt=%s\n",
                term ? term : "(null)", prompt ? prompt : "(null)");
        return 1;
    }
    struct termios attributes;
    if (tcgetattr(STDIN_FILENO, &attributes) != 0) {
        perror("managed tty tcgetattr");
        return 7;
    }
    if ((attributes.c_lflag & (ECHO | ICANON)) != (ECHO | ICANON)) {
        fprintf(stderr, "managed tty lacks canonical echo: lflag=%#lx\n",
                (unsigned long)attributes.c_lflag);
        return 8;
    }
    int tty = open("/dev/tty", O_RDWR);
    if (tty < 0) {
        perror("open /dev/tty");
        return 2;
    }
    if (!isatty(tty)) {
        fprintf(stderr, "managed /dev/tty is not a tty\n");
        close(tty);
        return 3;
    }
    pid_t process_group = getpgrp();
    pid_t foreground_group = tcgetpgrp(tty);
    if (foreground_group != process_group) {
        fprintf(stderr, "managed tty pgrp=%d foreground=%d\n",
                process_group, foreground_group);
        close(tty);
        return 4;
    }
    if (tcsetpgrp(tty, process_group) != 0) {
        perror("managed tty tcsetpgrp");
        close(tty);
        return 5;
    }
    close(tty);
    const char prefix[] = "managed tty ";
    const char suffix[] = "ready\n";
    struct iovec output[] = {
        {.iov_base = (void *)prefix, .iov_len = sizeof(prefix) - 1},
        {.iov_base = (void *)suffix, .iov_len = sizeof(suffix) - 1},
    };
    if (writev(STDOUT_FILENO, output, 2) !=
        (ssize_t)(sizeof(prefix) + sizeof(suffix) - 2)) {
        perror("writev managed tty");
        return 6;
    }
    return 0;
}
