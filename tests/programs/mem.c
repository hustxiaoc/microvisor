/* Stage 1 fixture: exercises the toy virtual-memory allocator.
 *
 * Covers, in order:
 *   - brk growth (sbrk) and that the returned memory is actually writable
 *     (the pre-mapped brk arena);
 *   - brk shrink then re-grow: Linux unmaps above the break, so the new
 *     pages must read as zeros (the arena is pre-mapped, so the Sentry has
 *     to zero them explicitly);
 *   - anonymous mmap allocation, use, and munmap (the mmap arena free list);
 *   - a raw write(2), bypassing stdio entirely.
 *
 * Expected sandbox behavior: prints "mem ok", exits 0.
 */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>

int main(void) {
    /* brk: grow the heap by two pages and touch every byte. */
    void *heap = sbrk(0);
    if (sbrk(2 * 4096) == (void *)-1) {
        puts("brk grow failed");
        return 1;
    }
    memset(heap, 0x41, 2 * 4096);

    /* Shrink back, then grow again. */
    if (sbrk(-2 * 4096) == (void *)-1) {
        puts("brk shrink failed");
        return 6;
    }
    if (sbrk(2 * 4096) == (void *)-1) {
        puts("brk regrow failed");
        return 7;
    }
    for (int i = 0; i < 2 * 4096; i++) {
        if (((unsigned char *)heap)[i] != 0) {
            puts("brk regrow not zeroed");
            return 8;
        }
    }

    /* mmap: allocate, touch, free. */
    void *m = mmap(NULL, 4 * 4096, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) {
        puts("mmap failed");
        return 2;
    }
    memset(m, 0x42, 4 * 4096);
    if (munmap(m, 4 * 4096) != 0) {
        puts("munmap failed");
        return 3;
    }

    /* Re-allocate: the toy allocator should reuse the freed range. */
    void *m2 = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m2 == MAP_FAILED) {
        puts("mmap reuse failed");
        return 4;
    }
    memset(m2, 0x43, 4096);

    /* Raw write, no stdio. */
    if (write(1, "mem ok\n", 7) != 7) {
        return 5;
    }
    return 0;
}
