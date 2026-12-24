/*
 * What the egress logs when it cannot write. The calls that touch the partial
 * file are replaced by ones that fail on request, so no disk has to be full.
 */
#include "sim.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;
#define CHECK(cond) do { if (!(cond)) { failures++; \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)

static char records[8192];
static void test_log(struct clapet_ring *log, const char *fmt, ...)
{
    size_t used = strlen(records);
    va_list ap;

    (void)log;
    va_start(ap, fmt);
    vsnprintf(records + used, sizeof records - used, fmt, ap);
    va_end(ap);
    strncat(records, "\n", sizeof records - strlen(records) - 1);
}

/* 0 does not fail; otherwise the errno to fail with, or -1 for a short write. */
static int fail_openat, fail_ftruncate, fail_pwrite, fail_fsync, fail_pread;

static int test_openat(int fd, const char *name, int flags, ...)
{
    va_list ap;

    va_start(ap, flags);
    int mode = flags & O_CREAT ? va_arg(ap, int) : 0;
    va_end(ap);
    if (fail_openat && (flags & O_CREAT)) { errno = fail_openat; return -1; }
    return openat(fd, name, flags, mode);
}

static int test_ftruncate(int fd, off_t n)
{
    if (fail_ftruncate) { errno = fail_ftruncate; return -1; }
    return ftruncate(fd, n);
}
static ssize_t test_pwrite(int fd, const void *p, size_t n, off_t at)
{
    if (fail_pwrite == -1) return (ssize_t)(n / 2);
    if (fail_pwrite) { errno = fail_pwrite; return -1; }
    return pwrite(fd, p, n, at);
}
static int test_fsync(int fd)
{
    if (fail_fsync) { errno = fail_fsync; return -1; }
    return fsync(fd);
}
static ssize_t test_pread(int fd, void *p, size_t n, off_t at)
{
    if (fail_pread) { errno = fail_pread; return -1; }
    return pread(fd, p, n, at);
}

#define sim_log test_log
#define openat test_openat
#define ftruncate test_ftruncate
#define pwrite test_pwrite
#define fsync test_fsync
#define pread test_pread
#include "../sim/egress.c"

#define CHUNKS 3u
#define TOTAL ((CHUNKS - 1u) * CLAPET_CHUNK_DATA + 5u)

static uint8_t content[TOTAL];
static uint32_t egress_iface;

/* Sends every chunk of the transfer whose id is made of n, under a hash that
 * is not its content's if wrong is set. */
static void send(uint8_t n, uint64_t now, int wrong)
{
    static struct clapet_msg m;
    struct clapet_chunk_hdr h;
    struct clapet_sha256 sha;

    memset(&h, 0, sizeof h);
    memcpy(h.magic, "CLPT", 4);
    h.type = CLAPET_CHUNK_TYPE_DATA;
    memset(h.transfer_id, n, 16);
    h.total_len = TOTAL;
    h.count = CHUNKS;
    clapet_sha256_init(&sha);
    clapet_sha256_update(&sha, content, TOTAL);
    clapet_sha256_final(&sha, h.sha256);
    h.sha256[0] ^= (uint8_t)wrong;
    for (h.index = 0; h.index < CHUNKS; h.index++) {
        uint32_t dl = clapet_chunk_data_len(TOTAL, h.index);
        m.kind = CLAPET_KIND_DATA;
        m.flow_id = clapet_policy.flows[0].id;
        m.len = CLAPET_CHUNK_HEADER + dl;
        memcpy(m.payload, &h, sizeof h);
        memcpy(m.payload + CLAPET_CHUNK_HEADER, content + h.index * CLAPET_CHUNK_DATA, dl);
        CHECK(clapet_chunk_valid(m.payload, m.len));
        on_chunk(&m, egress_iface, now);
    }
}

static void send_all(uint8_t n, uint64_t now)
{
    send(n, now, 0);
}

static int count(const char *what)
{
    int n = 0;
    for (const char *p = records; (p = strstr(p, what)) != 0; p += strlen(what))
        n++;
    return n;
}

static int released(uint8_t n)
{
    uint8_t id[16];
    char u[37], name[48];

    memset(id, n, 16);
    sim_uuid_format(id, u);
    snprintf(name, sizeof name, "%s.pkg", u);
    return faccessat(dfd, name, F_OK, 0) == 0;
}

int main(void)
{
    char dir[] = "/tmp/test_egress.XXXXXX", partial[64], cmd[96];

    CHECK(mkdtemp(dir) != 0);
    snprintf(partial, sizeof partial, "%s/.partial", dir);
    CHECK(mkdir(partial, 0700) == 0);
    dfd = open(dir, O_RDONLY | O_DIRECTORY);
    pfd = open(partial, O_RDONLY | O_DIRECTORY);
    CHECK(dfd >= 0 && pfd >= 0);
    egress_iface = clapet_policy.flows[0].egress;
    for (unsigned i = 0; i < TOTAL; i++)
        content[i] = (uint8_t)(i * 7u);

    /* Nothing fails: nothing is said of a failure. */
    send_all(1, 1);
    CHECK(released(1) && count("delivered ") == 1 && count("write_failed") == 0);

    /* The disk is full: one record for all chunks, and a repeat completes it. */
    records[0] = 0;
    fail_pwrite = ENOSPC;
    send_all(2, 10);
    CHECK(!released(2) && count("delivered ") == 0 && count("corrupt") == 0);
    CHECK(count("write_failed id=02020202-0202-0202-0202-020202020202 step=write "
                "reason=disk_full errno=28\n") == 1 && count("write_failed") == 1);
    fail_pwrite = 0;
    send_all(2, 20);
    CHECK(released(2) && count("delivered ") == 1 && count("write_failed") == 1);

    /* Another error, and a write that stops part way. */
    records[0] = 0;
    fail_pwrite = EIO;
    send_all(3, 30);
    CHECK(count("step=write reason=io_error errno=5\n") == 1);
    fail_pwrite = -1;
    send_all(4, 30);
    CHECK(count("step=write reason=disk_full errno=28\n") == 1 && count("write_failed") == 2);
    CHECK(!released(3) && !released(4));
    fail_pwrite = 0;

    /* The partial file cannot be made: at most one record a second for one
     * transfer, and one for each of two that fail together. */
    records[0] = 0;
    fail_ftruncate = EDQUOT;
    send_all(5, 2000);
    send_all(5, 2500);
    CHECK(count("step=create reason=disk_full") == 1);
    send_all(6, 2600);
    CHECK(count("write_failed id=06060606") == 1);
    send_all(6, 3700);
    CHECK(count("write_failed id=06060606") == 2 && count("write_failed") == 3);
    fail_ftruncate = 0;
    send_all(5, 4000);
    CHECK(released(5) && !released(6));
    fail_openat = EACCES;
    send_all(6, 4800); /* more than a second after its last record */
    fail_openat = 0;
    CHECK(count("write_failed id=06060606-0606-0606-0606-060606060606 step=create "
                "reason=io_error errno=13\n") == 1);

    /* All was written and cannot be made to last or read back: not released,
     * and not called corrupt, which is what other content is. */
    records[0] = 0;
    fail_fsync = ENOSPC;
    send_all(7, 5000);
    fail_fsync = 0;
    fail_pread = EIO;
    send_all(8, 5000);
    fail_pread = 0;
    CHECK(count("step=verify reason=disk_full errno=28\n") == 1);
    CHECK(count("step=verify reason=io_error errno=5\n") == 1);
    CHECK(count("incomplete reason=write_failed ") == 2 && count("corrupt") == 0);
    CHECK(!released(7) && !released(8));
    send_all(7, 6000);
    CHECK(released(7));

    /* Content that does not match its hash is never released. */
    records[0] = 0;
    send(9, 7000, 1);
    CHECK(!released(9) && count("corrupt id=09090909") == 1 && count("write_failed") == 0);

    snprintf(cmd, sizeof cmd, "rm -rf '%s'", dir);
    CHECK(system(cmd) == 0);
    if (failures)
        return 1;
    printf("test_egress: ok\n");
    return 0;
}
