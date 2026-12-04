// Stage 23 fixture: print every argument exactly so integration tests can
// compare Linux binfmt_script argv rewriting with Avisor's virtual execve.
#include <stdio.h>

int main(int argc, char **argv) {
    for (int index = 0; index < argc; index++) {
        printf("argv[%d]=<%s>\n", index, argv[index]);
    }
    return 43;
}
