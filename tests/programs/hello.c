/* Stage 1 fixture: the "hello world" milestone binary.
 *
 * Deliberately uses stdio (printf) rather than raw write(2): glibc's stdio
 * exercises more of the sandbox (fstat on stdout for buffering, malloc for
 * the buffer via brk, writev for the flush) than a bare write would.
 *
 * Expected sandbox behavior: prints the line, exits with code 42.
 */
#include <stdio.h>

int main(void) {
    printf("hello from sandbox\n");
    return 42;
}
