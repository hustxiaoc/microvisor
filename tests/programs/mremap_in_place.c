// Verify the Stage 5 private-arena adjacent-growth path. The Sentry reserves
// the arena tail, and the child trampoline must replace that reservation with
// a real zero-filled VMA extension without changing the mapping address.

#define _GNU_SOURCE
#include <stdio.h>
#include <sys/mman.h>

int main(void) {
    const size_t old_length = 2 * 1024 * 1024;
    const size_t new_length = 3 * 1024 * 1024;
    char *mapping = mmap(NULL, old_length, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) return 1;
    mapping[0] = 'a';
    mapping[old_length - 1] = 'z';

    char *grown = mremap(mapping, old_length, new_length, MREMAP_MAYMOVE);
    if (grown == MAP_FAILED) return 2;
    if (grown != mapping) return 3;
    if (grown[0] != 'a' || grown[old_length - 1] != 'z') return 4;
    if (grown[new_length - 1] != 0) return 5;
    grown[new_length - 1] = 'x';
    if (munmap(grown, new_length) != 0) return 6;

    puts("mremap in place ok");
    return 0;
}
