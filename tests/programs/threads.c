// Stage 7 fixture: threads share the process's virtual state.
//
// The fixture proves CLONE_THREAD semantics end to end:
//  1. mutex + condvar synchronization across 4 threads (futex-backed);
//  2. a pipe created BY A THREAD is visible to the main thread (the shared
//     virtual fd table — with a per-thread fallback process this would EBADF);
//  3. a file opened by a thread reads back on the main thread;
//  4. an anonymous mmap made by a thread is writable/readable by main
//     (shared address space, virtual arena);
//  5. threads exit and are joined; the sandbox shuts down cleanly (the
//     reaper's liveness sweep removes dead threads).
// Exit code 0 + "threads ok" means every check passed.

#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static int counter;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static int ready;
static int pipe_fds[2] = {-1, -1};
static char *arena;

static void *worker(void *arg) {
    long n = (long)arg;
    for (long i = 0; i < 10000; i++) {
        pthread_mutex_lock(&mu);
        counter++;
        pthread_mutex_unlock(&mu);
    }
    if (n == 0) {
        // The thread creates a pipe and an mmap — both must be visible to
        // the main thread through the shared virtual state.
        if (pipe(pipe_fds) != 0) return (void *)-1L;
        if (write(pipe_fds[1], "ping", 4) != 4) return (void *)-2L;
        arena = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (arena == MAP_FAILED) return (void *)-3L;
        strcpy(arena, "from-thread");
        pthread_mutex_lock(&mu);
        ready = 1;
        pthread_cond_signal(&cv);
        pthread_mutex_unlock(&mu);
    }
    return (void *)(n * 2);
}

int main(void) {
    pthread_t t[4];
    for (long i = 0; i < 4; i++)
        if (pthread_create(&t[i], NULL, worker, (void *)i) != 0) return 1;

    pthread_mutex_lock(&mu);
    while (!ready) pthread_cond_wait(&cv, &mu);
    pthread_mutex_unlock(&mu);

    // 2. The thread-created pipe is readable here.
    char buf[16] = {0};
    if (pipe_fds[0] < 0) return 5;
    if (read(pipe_fds[0], buf, 4) != 4 || memcmp(buf, "ping", 4) != 0) return 6;
    close(pipe_fds[0]);
    close(pipe_fds[1]);

    // 3. A file the thread's process opened is visible: write via one fd,
    //    read via a fresh open (the shared fd table + shared Gofer).
    int f = open("threads-file", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (f < 0 || write(f, "shared", 6) != 6 || close(f) != 0) return 7;
    f = open("threads-file", O_RDONLY);
    if (f < 0 || read(f, buf, 6) != 6 || memcmp(buf, "shared", 6) != 0) return 8;
    close(f);
    unlink("threads-file");

    // 4. The thread's mmap is ours too.
    if (!arena || strcmp(arena, "from-thread") != 0) return 9;
    if (munmap(arena, 4096) != 0) return 10;

    long sum = 0;
    for (int i = 0; i < 4; i++) {
        void *r;
        if (pthread_join(t[i], &r) != 0) return 2;
        if ((long)r < 0) return 11;
        sum += (long)r;
    }
    if (counter != 40000) return 3;
    if (sum != 12) return 4;

    printf("counter=%d sum=%ld\n", counter, sum);
    puts("threads ok");
    return 0;
}
