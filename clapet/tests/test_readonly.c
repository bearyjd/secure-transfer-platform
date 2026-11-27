/*
 * The receiver's mapping must be read-only in a way the receiver cannot
 * undo. This test plays a hostile receiver holding only the read-only
 * descriptor and checks that the kernel refuses every way of writing.
 */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "sim.h"

static int failures;
#define CHECK(cond) do { if (!(cond)) { failures++; \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)

int main(void)
{
    struct sim_ring r;

    CHECK(sim_ring_create(&r, "test") == 0);
    struct clapet_ring *w = sim_map_rw(r.rw_fd);
    CHECK(w != 0);
    clapet_ring_put(w, CLAPET_KIND_DATA, 1, "x", 1);

    pid_t pid = fork();
    if (pid == 0) {
        /* The receiver: drop the writable descriptor and mapping first. */
        munmap(w, CLAPET_RING_BYTES);
        close(r.rw_fd);
        const struct clapet_ring *ro = sim_map_ro(r.ro_fd);
        if (!ro)
            _exit(10);
        static struct clapet_msg m;
        struct clapet_reader rd = { 0, 0 };
        if (clapet_ring_get(ro, &rd, &m) != CLAPET_RING_OK)
            _exit(11); /* reading works */
        if (mmap(0, CLAPET_RING_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, r.ro_fd, 0) != MAP_FAILED)
            _exit(12); /* a writable shared mapping must be refused */
        if (mprotect((void *)ro, CLAPET_RING_BYTES, PROT_READ | PROT_WRITE) == 0)
            _exit(13); /* upgrading the mapping must be refused */
        if (write(r.ro_fd, "y", 1) >= 0)
            _exit(14); /* writing through the descriptor must be refused */
        if (ftruncate(r.ro_fd, 0) == 0)
            _exit(15);
        ((struct clapet_ring *)ro)->cells[0].payload[0] = 'y'; /* must fault */
        _exit(16);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV);
    if (WIFEXITED(status))
        fprintf(stderr, "receiver exited with %d\n", WEXITSTATUS(status));
    CHECK(w->cells[0].payload[0] == 'x'); /* and nothing changed */

    if (failures)
        return 1;
    printf("test_readonly: ok\n");
    return 0;
}
