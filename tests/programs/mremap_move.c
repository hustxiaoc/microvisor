// Force the Stage 5 private-arena mremap path to relocate a large mapping.
// APT grows a 24 MiB cache mapping to 25 MiB with MREMAP_MAYMOVE; preserving
// both endpoint bytes and writable tail pages covers that exact VMA shape.

#define _GNU_SOURCE
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>

int main(void) {
    const size_t old_length = 24 * 1024 * 1024;
    const size_t new_length = 25 * 1024 * 1024;
    char *mapping = mmap(NULL, old_length, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) return 1;

    char *blocker = mmap(NULL, 1024 * 1024, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (blocker == MAP_FAILED) return 2;
    mapping[0] = 'a';
    mapping[old_length - 1] = 'z';

    char *moved = mremap(mapping, old_length, new_length, MREMAP_MAYMOVE);
    if (moved == MAP_FAILED) return 3;
    // Native mmap placement is commonly top-down, so `blocker` may land on
    // the other side and permit in-place growth. Avisor's arena is first-fit
    // ascending, making these two allocations adjacent and forcing its move
    // path; both outcomes must preserve data and make the new tail writable.
    if (moved[0] != 'a' || moved[old_length - 1] != 'z') return 4;
    moved[new_length - 1] = 'x';
    if (moved[new_length - 1] != 'x') return 5;

    if (munmap(blocker, 1024 * 1024) != 0) return 6;
    if (munmap(moved, new_length) != 0) return 7;
    puts("mremap move ok");
    return 0;
}
