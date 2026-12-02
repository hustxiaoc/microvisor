/*
 * Stage 6 dynamic-linking fixture.
 *
 * Unlike every earlier fixture, this program is intentionally compiled
 * without -static. The kernel normally starts its PT_INTERP loader, which
 * maps libc with file-backed mmap before transferring control here.
 */
#include <stdio.h>

int main(void) {
    puts("dynamic hello");
    return 23;
}
