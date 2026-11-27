#include "sim.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

int sim_ring_create(struct sim_ring *r, const char *name)
{
    char path[64];

    r->rw_fd = memfd_create(name, MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (r->rw_fd < 0)
        return -1;
    if (ftruncate(r->rw_fd, CLAPET_RING_BYTES) < 0)
        return -1;
    if (fcntl(r->rw_fd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL) < 0)
        return -1;
    /* A second, read-only description of the same memory. A process that
     * holds only this one cannot create a writable shared mapping. */
    snprintf(path, sizeof path, "/proc/self/fd/%d", r->rw_fd);
    r->ro_fd = open(path, O_RDONLY | O_CLOEXEC);
    return r->ro_fd < 0 ? -1 : 0;
}

struct clapet_ring *sim_map_rw(int rw_fd)
{
    void *p = mmap(0, CLAPET_RING_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, rw_fd, 0);
    return p == MAP_FAILED ? 0 : p;
}

const struct clapet_ring *sim_map_ro(int ro_fd)
{
    void *p = mmap(0, CLAPET_RING_BYTES, PROT_READ, MAP_SHARED, ro_fd, 0);
    return p == MAP_FAILED ? 0 : p;
}

uint64_t sim_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

void sim_sleep_us(unsigned us)
{
    struct timespec ts = { us / 1000000u, (long)(us % 1000000u) * 1000L };
    nanosleep(&ts, 0);
}

void sim_log(struct clapet_ring *log, const char *fmt, ...)
{
    char line[512];
    va_list ap;

    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof line, fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    if (n >= (int)sizeof line)
        n = sizeof line - 1;
    clapet_ring_put(log, CLAPET_KIND_LOG, 0, line, (uint32_t)n);
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1; /* lowercase only: one canonical spelling per id */
}

int sim_uuid_parse(const char *s, uint8_t out[16])
{
    int n = 0;

    for (int i = 0; i < 36; i++) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (s[i] != '-')
                return -1;
            continue;
        }
        int hi = hexval(s[i]);
        int lo = hi < 0 ? -1 : hexval(s[i + 1]);
        if (hi < 0 || lo < 0)
            return -1;
        out[n++] = (uint8_t)(hi << 4 | lo);
        i++;
    }
    return n == 16 ? 0 : -1;
}

void sim_hex(const uint8_t *p, unsigned n, char *out)
{
    static const char d[] = "0123456789abcdef";
    for (unsigned i = 0; i < n; i++) {
        out[2 * i] = d[p[i] >> 4];
        out[2 * i + 1] = d[p[i] & 15];
    }
    out[2 * n] = 0;
}

void sim_uuid_format(const uint8_t id[16], char out[37])
{
    char h[33];
    sim_hex(id, 16, h);
    snprintf(out, 37, "%.8s-%.4s-%.4s-%.4s-%.12s", h, h + 8, h + 12, h + 16, h + 20);
}

int sim_mkdir_p(const char *path)
{
    char buf[4096];
    size_t len = strlen(path);

    if (len == 0 || len >= sizeof buf)
        return -1;
    memcpy(buf, path, len + 1);
    for (char *p = buf + 1; *p; p++) {
        if (*p == '/') {
            *p = 0;
            if (mkdir(buf, 0750) < 0 && errno != EEXIST)
                return -1;
            *p = '/';
        }
    }
    if (mkdir(buf, 0750) < 0 && errno != EEXIST)
        return -1;
    return 0;
}
