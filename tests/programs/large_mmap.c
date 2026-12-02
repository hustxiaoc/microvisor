// Large sparse mmap and executable-protection fixture.
//
// V8 reserves address-space subspaces larger than Microvisor's original
// 256 MiB private arena and later adds PROT_EXEC to anonymous code pages.
// This fixture verifies both Linux-visible contracts without executing
// generated machine code.

#define _GNU_SOURCE
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>

enum {
    RESERVATION_SIZE = 512 * 1024 * 1024,
};

int main(void) {
    void *reservation = mmap(NULL, RESERVATION_SIZE, PROT_NONE,
                             MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
                             -1, 0);
    if (reservation == MAP_FAILED) return 1;

    long page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) return 2;
    if (mprotect(reservation, (size_t)page_size,
                 PROT_READ | PROT_WRITE | PROT_EXEC) != 0) return 3;

    *(volatile unsigned char *)reservation = 0xc3;
    if (munmap(reservation, RESERVATION_SIZE) != 0) return 4;
    puts("large mmap ok");
    return 0;
}
