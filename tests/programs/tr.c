// Stage 4 fixture: transliterate stdin to stdout (tr a-z A-Z), the second
// half of the milestone pipeline.
#include <ctype.h>
#include <stdio.h>

int main(void) {
    int c;
    while ((c = getchar()) != EOF) {
        putchar(toupper(c));
    }
    return 0;
}
