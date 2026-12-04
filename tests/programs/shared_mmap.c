// Stage 11 fixture: coherent MAP_SHARED file mappings via the page cache.
//
// Checks the observable contracts of the shared arena + page cache:
//  1. a MAP_SHARED file mapping sees the file's content (eager copy-in);
//  2. writes to the mapping reach the file at msync (write-back);
//  3. a fork child's writes to the inherited mapping are visible to the
//     parent (one physical shared arena);
//  4. munmap writes back too;
//  5. MAP_SHARED|ANONYMOUS is coherent across fork (the Stage 1 private
//     arena would COW it — wrong);
//  6. munmap rounds a file-size length up to the mapped page extent, so
//     repeated ldconfig-style mappings do not leak the shared arena.
// Exit code 0 + "shared ok" means every check passed.

#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
    // Setup: a file with one page of 'A'.
    int fd = open("shared-file", O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0) return 1;
    char page[4096];
    memset(page, 'A', sizeof page);
    if (write(fd, page, sizeof page) != sizeof page) return 2;

    // 1. Map it shared and see the content.
    char *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED) return 3;
    if (m[0] != 'A' || m[4095] != 'A') return 4;

    // 2. Write through the mapping; msync must reach the file.
    m[0] = 'B';
    if (msync(m, 4096, MS_SYNC) != 0) return 5;
    char chk[4] = {0};
    if (pread(fd, chk, 1, 0) != 1 || chk[0] != 'B') return 6;

    // 3. fork: the child's writes to the inherited mapping are ours.
    pid_t pid = fork();
    if (pid < 0) return 7;
    if (pid == 0) {
        m[1] = 'C';
        _exit(0);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) return 8;
    if (m[1] != 'C') return 9; // shared physical pages, not COW

    // 4. munmap writes back.
    m[2] = 'D';
    if (munmap(m, 4096) != 0) return 10;
    if (pread(fd, chk, 1, 2) != 1 || chk[0] != 'D') return 11;
    close(fd);

    // 5. MAP_SHARED|ANONYMOUS across fork.
    char *a = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (a == MAP_FAILED) return 12;
    a[0] = 'x';
    pid = fork();
    if (pid < 0) return 13;
    if (pid == 0) {
        a[0] = 'y';
        _exit(0);
    }
    if (waitpid(pid, &status, 0) != pid) return 14;
    if (a[0] != 'y') return 15;
    if (munmap(a, 4096) != 0) return 16;

    // 6. Linux accepts a non-page-aligned munmap length and rounds it up.
    // Distinct offsets make every mapping a separate cache extent. Without
    // releasing the rounded two-page allocation, 140 iterations exhaust
    // Avisor's 256 MiB shared arena even though each VMA is immediately
    // unmapped. A real file payload also verifies that reusing pages left
    // read-only by the previous mapping can still be populated.
    fd = open("shared-large", O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0) return 17;
    const size_t file_size = 2 * 1024 * 1024 - 1;
    if (ftruncate(fd, 140 * 4096 + file_size) != 0) return 18;
    for (off_t index = 0; index < 140; ++index) {
        void *mapping = mmap(NULL, file_size, PROT_READ, MAP_SHARED, fd,
                             index * 4096);
        if (mapping == MAP_FAILED) return 19;
        if (munmap(mapping, file_size) != 0) return 20;
    }
    close(fd);

    unlink("shared-file");
    unlink("shared-large");
    puts("shared ok");
    return 0;
}
