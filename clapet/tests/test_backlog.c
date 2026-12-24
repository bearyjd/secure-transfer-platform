/*
 * A disk that is slower than the ring must not cost a transfer. The egress runs
 * as its own process, as in clapet-sim, and its fsync does not return until the
 * sender has written everything: the slowest disk there can be.
 */
#include "sim.h"

#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int failures;
#define CHECK(cond) do { if (!(cond)) { failures++; \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)

static _Atomic int *disk_answers; /* shared with the egress of the test only */
static _Atomic uint64_t *cells_read; /* likewise */
static int records;

static int test_fsync(int fd)
{
    (void)fd;
    while (!atomic_load(disk_answers))
        sim_sleep_us(1000);
    return 0;
}

static enum clapet_ring_result test_ring_get(const struct clapet_ring *in,
                                             struct clapet_reader *reader,
                                             struct clapet_msg *out)
{
    enum clapet_ring_result r = clapet_ring_get(in, reader, out);
    atomic_store(cells_read, reader->cursor);
    return r;
}

static void test_log(struct clapet_ring *log, const char *fmt, ...)
{
    va_list ap;

    (void)log;
    va_start(ap, fmt);
    vdprintf(records, fmt, ap);
    va_end(ap);
    dprintf(records, "\n");
}

#define BACKLOG 4096u
#define fsync test_fsync
#define sim_log test_log
#define clapet_ring_get test_ring_get
#include "../sim/egress.c"

#define PARTIAL_TIMEOUT_S 2
#define WAITS_LIMIT 100u
#define WAITED_LIMIT_MS 10000u

static struct clapet_ring *ring;
static const struct clapet_flow *flow;
static uint64_t next_us;

/* A busy machine can hold up the egress for longer than the ring lasts. That is
 * not what this tests, so the sender waits while the ring is half full. After a
 * hold-up the egress empties the ring at once, so the sender waits a few times
 * only. An egress that is steadily too slow makes it wait for nearly every cell,
 * and one that stops for good makes it wait too long: both fail here. One that
 * reads in bursts with pauses between them may not. */
static void wait_for_reader(void)
{
    static unsigned waits;     /* both of all cells so far */
    static uint64_t waited_ms;
    uint64_t start = sim_now_ms();

    if (waits > WAITS_LIMIT || waited_ms > WAITED_LIMIT_MS ||
        atomic_load(&ring->write_seq) - atomic_load(cells_read) < CLAPET_RING_CELLS / 2)
        return;
    waits++;
    while (atomic_load(&ring->write_seq) - atomic_load(cells_read) >= CLAPET_RING_CELLS / 2 &&
           waited_ms + (sim_now_ms() - start) <= WAITED_LIMIT_MS)
        sim_sleep_us(200);
    waited_ms += sim_now_ms() - start;
    if (waits > WAITS_LIMIT || waited_ms > WAITED_LIMIT_MS) {
        fprintf(stderr, "waited %u times, %llu ms\n", waits, (unsigned long long)waited_ms);
        CHECK(!"the egress keeps up with its ring while the disk is busy");
    }
}

/* One chunk of transfer n, no faster than the pace ingress keeps. */
static void put(uint32_t n, uint64_t total, uint32_t index)
{
    static uint8_t content[2 * CLAPET_CHUNK_DATA];
    uint8_t id[16] = { 0 }, digest[32], payload[CLAPET_CELL_PAYLOAD];
    struct clapet_sha256 sha;
    struct timespec at;

    memcpy(id, &n, sizeof n);
    clapet_sha256_init(&sha);
    clapet_sha256_update(&sha, content, total);
    clapet_sha256_final(&sha, digest);
    uint32_t len = clapet_chunk_build(payload, id, total, index, digest,
                                      content + index * CLAPET_CHUNK_DATA,
                                      clapet_chunk_data_len(total, index));
    next_us += 312;
    at.tv_sec = (time_t)(next_us / 1000000u);
    at.tv_nsec = (long)(next_us % 1000000u) * 1000L;
    clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &at, 0);
    wait_for_reader();
    clapet_ring_put(ring, CLAPET_KIND_DATA, flow->id, payload, len);
}

static int is_released(const char *dir, uint32_t n)
{
    uint8_t id[16] = { 0 };
    char u[37], path[128];

    memcpy(id, &n, sizeof n);
    sim_uuid_format(id, u);
    snprintf(path, sizeof path, "%s/%s.pkg", dir, u);
    return access(path, F_OK) == 0;
}

static unsigned count_released(const char *dir, uint32_t files)
{
    unsigned n = 0;
    for (uint32_t i = 1; i <= files; i++)
        n += (unsigned)is_released(dir, i);
    return n;
}

/* Sends the files, each twice in a row, around the two halves of file 0, and
 * lets the disk answer only after that. Returns how many files were released. */
static unsigned run(uint32_t files, char *log, size_t log_size)
{
    char dir[] = "/tmp/test_backlog.XXXXXX", path[64], cmd[96];
    unsigned n = 0, before;

    CHECK(mkdtemp(dir) != 0);
    snprintf(path, sizeof path, "%s/.log", dir);
    records = open(path, O_RDWR | O_CREAT | O_APPEND, 0600);
    CHECK(records >= 0);
    ring = mmap(0, CLAPET_RING_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(ring != MAP_FAILED);
    atomic_store(disk_answers, 0);
    atomic_store(cells_read, 0);

    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        _exit(role_egress(flow->egress, dir, ring, 0, PARTIAL_TIMEOUT_S));
    }

    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    next_us = (uint64_t)now.tv_sec * 1000000u + (uint64_t)now.tv_nsec / 1000u;
    put(0, 2 * CLAPET_CHUNK_DATA, 0);
    for (uint32_t i = 1; i <= files; i++)
        for (int pass = 0; pass < 2; pass++)
            put(i, 1000, 0);
    put(0, 2 * CLAPET_CHUNK_DATA, 1);
    /* File 0 arrived in time. That its second half then waited in memory for
     * longer than the timeout must not count against it. */
    sim_sleep_us(PARTIAL_TIMEOUT_S * 1000000u + 500000u);
    atomic_store(disk_answers, 1);

    do { /* until nothing new has come for two seconds */
        before = n;
        sim_sleep_us(2000000);
        n = count_released(dir, files);
    } while (n != before);
    CHECK(waitpid(pid, 0, WNOHANG) == 0); /* still running */
    if (n == files)
        CHECK(is_released(dir, 0));
    /* The memory is free again: what comes now is received. */
    clock_gettime(CLOCK_MONOTONIC, &now);
    next_us = (uint64_t)now.tv_sec * 1000000u + (uint64_t)now.tv_nsec / 1000u;
    put(files + 1, 1000, 0);
    for (int i = 0; i < 100 && !is_released(dir, files + 1); i++)
        sim_sleep_us(100000);
    CHECK(is_released(dir, files + 1));
    kill(pid, SIGKILL);
    waitpid(pid, 0, 0);

    ssize_t got = pread(records, log, log_size - 1, 0);
    log[got > 0 ? got : 0] = 0;
    close(records);
    munmap(ring, CLAPET_RING_BYTES);
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", dir);
    CHECK(system(cmd) == 0);
    return n;
}

int main(void)
{
    static char log[1 << 20];
    unsigned n;

    flow = &clapet_policy.flows[0];
    disk_answers = mmap(0, sizeof *disk_answers, PROT_READ | PROT_WRITE,
                        MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(disk_answers != MAP_FAILED);
    cells_read = mmap(0, sizeof *cells_read, PROT_READ | PROT_WRITE,
                      MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(cells_read != MAP_FAILED);

    /* Three rings full of cells, and all of it is released. */
    n = run(1500, log, sizeof log);
    if (n != 1500)
        fprintf(stderr, "released %u of 1500\n", n);
    CHECK(n == 1500);
    CHECK(!strstr(log, "lost=") && !strstr(log, "incomplete"));

    /* More than memory holds: the rest is lost, and the log says so. */
    n = run(3000, log, sizeof log);
    CHECK(n >= BACKLOG / 2 - 1 && n < 3000);
    CHECK(strstr(log, "backlog=") && !strstr(log, "ring="));

    if (failures)
        return 1;
    printf("test_backlog: ok\n");
    return 0;
}
