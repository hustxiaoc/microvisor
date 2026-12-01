// Stage 4 fixture: a micro shell — the milestone driver. Implements exactly
// the pipeline subset a real shell uses, with the same syscalls:
//
//   minish -c 'cmd args... | cmd args... > outfile'
//
// fork + pipe + dup2 + open(O_CREAT|O_TRUNC) + execve + wait4. Programs
// resolve like a PATH-less shell: a slash means literal, otherwise /bin/<p>.
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
extern char **environ;

#define MAX_CMDS 8
#define MAX_ARGS 16

struct cmd {
    char *argv[MAX_ARGS];
    int argc;
    char *outfile; // NULL or the '>' target
};

static int parse_pipeline(char *line, struct cmd *cmds) {
    int n = 0;
    char *save;
    for (char *seg = strtok_r(line, "|", &save); seg && n < MAX_CMDS;
         seg = strtok_r(NULL, "|", &save)) {
        struct cmd *c = &cmds[n++];
        c->argc = 0;
        c->outfile = NULL;
        char *toksave;
        for (char *tok = strtok_r(seg, " \t", &toksave); tok;
             tok = strtok_r(NULL, " \t", &toksave)) {
            if (strcmp(tok, ">") == 0) {
                tok = strtok_r(NULL, " \t", &toksave);
                if (!tok) { fprintf(stderr, "minish: '>' needs a file\n"); return -1; }
                c->outfile = tok;
            } else if (c->argc < MAX_ARGS - 1) {
                c->argv[c->argc++] = tok;
            }
        }
        c->argv[c->argc] = NULL;
        if (c->argc == 0) { fprintf(stderr, "minish: empty command\n"); return -1; }
    }
    return n;
}

static void resolve(char *path, size_t n, const char *prog) {
    if (strchr(prog, '/')) {
        snprintf(path, n, "%s", prog);
    } else {
        snprintf(path, n, "/bin/%s", prog);
    }
}

int main(int argc, char **argv) {
    if (argc != 3 || strcmp(argv[1], "-c") != 0) {
        fprintf(stderr, "usage: minish -c 'cmd [args] [| cmd [args] [> file]]'\n");
        return 2;
    }
    char line[1024];
    snprintf(line, sizeof line, "%s", argv[2]);

    struct cmd cmds[MAX_CMDS];
    int ncmds = parse_pipeline(line, cmds);
    if (ncmds <= 0) { fprintf(stderr, "minish: bad pipeline\n"); return 2; }

    int pipes[MAX_CMDS - 1][2];
    for (int i = 0; i + 1 < ncmds; i++) {
        if (pipe(pipes[i]) != 0) { perror("pipe"); return 1; }
    }

    pid_t pids[MAX_CMDS];
    for (int i = 0; i < ncmds; i++) {
        pid_t p = fork();
        if (p < 0) { perror("fork"); return 1; }
        if (p == 0) {
            // Child: wire stdin/stdout, then exec.
            if (i > 0) { dup2(pipes[i - 1][0], STDIN_FILENO); }
            if (i + 1 < ncmds) { dup2(pipes[i][1], STDOUT_FILENO); }
            for (int j = 0; j + 1 < ncmds; j++) { close(pipes[j][0]); close(pipes[j][1]); }
            if (cmds[i].outfile) {
                int fd = open(cmds[i].outfile, O_WRONLY | O_CREAT | O_TRUNC, 0666);
                if (fd < 0) { perror(cmds[i].outfile); _exit(1); }
                dup2(fd, STDOUT_FILENO);
                close(fd);
            }
            char path[256];
            resolve(path, sizeof path, cmds[i].argv[0]);
            execve(path, cmds[i].argv, environ);
            perror(path);
            _exit(127);
        }
        pids[i] = p;
    }
    for (int j = 0; j + 1 < ncmds; j++) { close(pipes[j][0]); close(pipes[j][1]); }

    int last = 0;
    for (int i = 0; i < ncmds; i++) {
        int status = 0;
        if (wait4(pids[i], &status, 0, NULL) < 0) { perror("wait4"); return 1; }
        if (WIFEXITED(status)) { last = WEXITSTATUS(status); }
        else { last = 128 + WTERMSIG(status); }
    }
    return last;
}
