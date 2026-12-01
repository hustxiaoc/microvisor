// Stage 4 fixture: the exec target. Proves the trampoline carried argv
// (prints its argument) and that the new image's syscalls are still
// supervised (prints via the trapped write path), exiting 42.
#include <stdio.h>

int main(int argc, char **argv) {
    printf("second ran: %s\n", argc > 1 ? argv[1] : "(no argv)");
    return 42;
}
