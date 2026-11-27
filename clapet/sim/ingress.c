/*
 * Ingress: takes complete files from a spool directory and writes them to
 * the ingress ring as chunks. Untrusted: the guard re-checks everything.
 *
 * Spool contract (see docs/CDS-INTEGRATION.md):
 *   <dir>/<flow-name>/<transfer-uuid>.pkg   written elsewhere, then renamed in
 *   <dir>/<flow-name>/sent/                 moved here once fully written to the ring
 *   <dir>/<flow-name>/rejected/             moved here if it cannot be sent
 * "sent" means submitted to the one-way path. It never means delivered.
 */
#include "sim.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static void pace(struct timespec *next, uint64_t interval_ns)
{
    next->tv_nsec += (long)(interval_ns % 1000000000u);
    next->tv_sec += (time_t)(interval_ns / 1000000000u);
    if (next->tv_nsec >= 1000000000L) {
        next->tv_nsec -= 1000000000L;
        next->tv_sec++;
    }
    clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, next, 0);
}

static void move_to(int dfd, const char *name, const char *sub)
{
    char dst[512];
    snprintf(dst, sizeof dst, "%s/%s", sub, name);
    if (renameat(dfd, name, dfd, dst) < 0)
        unlinkat(dfd, name, 0);
}

static void send_file(const struct clapet_flow *f, int dfd, const char *name,
                      struct clapet_ring *out, struct clapet_ring *log)
{
    uint8_t id[16], digest[32], payload[CLAPET_CELL_PAYLOAD];
    char hex[65];
    struct stat st;

    if (sim_uuid_parse(name, id) < 0) {
        sim_log(log, "rejected flow=%s name=%.80s reason=bad_name", f->name, name);
        move_to(dfd, name, "rejected");
        return;
    }
    int fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        (uint64_t)st.st_size > f->max_size) {
        close(fd);
        sim_log(log, "rejected flow=%s id=%.36s reason=size", f->name, name);
        move_to(dfd, name, "rejected");
        return;
    }
    uint64_t total = (uint64_t)st.st_size;
    const uint8_t *data = mmap(0, total, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (data == MAP_FAILED)
        return;

    struct clapet_sha256 sha;
    clapet_sha256_init(&sha);
    clapet_sha256_update(&sha, data, total);
    clapet_sha256_final(&sha, digest);

    /* Stay under the guard's rate limit; the guard enforces it regardless. */
    uint64_t interval_ns = 1000000000u / ((uint64_t)f->rate * 8u / 10u + 1u);
    uint32_t count = (uint32_t)clapet_chunk_count(total);
    struct timespec next;
    clock_gettime(CLOCK_MONOTONIC, &next);

    for (uint32_t pass = 0; pass < f->repeat; pass++) {
        for (uint32_t i = 0; i < count; i++) {
            uint32_t dl = clapet_chunk_data_len(total, i);
            uint32_t len = clapet_chunk_build(payload, id, total, i, digest,
                                              data + (uint64_t)i * CLAPET_CHUNK_DATA, dl);
            clapet_ring_put(out, CLAPET_KIND_DATA, f->id, payload, len);
            pace(&next, interval_ns);
        }
    }
    munmap((void *)data, total);
    sim_hex(digest, 32, hex);
    sim_log(log, "submitted flow=%s id=%.36s bytes=%llu chunks=%u repeat=%u sha256=%s",
            f->name, name, (unsigned long long)total, count, f->repeat, hex);
    move_to(dfd, name, "sent");
}

static void scan(const struct clapet_flow *f, int dfd, struct clapet_ring *out,
                 struct clapet_ring *log)
{
    int fd2 = dup(dfd);
    DIR *d = fd2 < 0 ? 0 : fdopendir(fd2);
    struct dirent *e;

    if (!d) {
        if (fd2 >= 0)
            close(fd2);
        return;
    }
    rewinddir(d);
    while ((e = readdir(d)) != 0) {
        size_t n = strlen(e->d_name);
        struct stat st;

        if (e->d_name[0] == '.' || (n > 4 && !strcmp(e->d_name + n - 4, ".tmp")))
            continue; /* a writer's temporary file */
        if (fstatat(dfd, e->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0 || S_ISDIR(st.st_mode))
            continue;
        if (!S_ISREG(st.st_mode) || n != 40 || strcmp(e->d_name + 36, ".pkg")) {
            sim_log(log, "rejected flow=%s name=%.80s reason=bad_name", f->name, e->d_name);
            move_to(dfd, e->d_name, "rejected");
            continue;
        }
        send_file(f, dfd, e->d_name, out, log);
    }
    closedir(d);
}

int role_ingress(uint32_t iface, const char *dir, struct clapet_ring *out,
                 struct clapet_ring *log)
{
    const struct clapet_policy *p = &clapet_policy;
    int dfds[CLAPET_MAX_FLOWS];
    char path[4096];

    for (uint32_t i = 0; i < p->n_flows; i++) {
        dfds[i] = -1;
        if (p->flows[i].ingress != iface)
            continue;
        const char *subs[] = { "", "/sent", "/rejected" };
        for (int s = 0; s < 3; s++) {
            snprintf(path, sizeof path, "%s/%s%s", dir, p->flows[i].name, subs[s]);
            if (sim_mkdir_p(path) < 0)
                return 1;
        }
        snprintf(path, sizeof path, "%s/%s", dir, p->flows[i].name);
        dfds[i] = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dfds[i] < 0)
            return 1;
    }
    sim_log(log, "ready");
    for (;;) {
        for (uint32_t i = 0; i < p->n_flows; i++)
            if (dfds[i] >= 0)
                scan(&p->flows[i], dfds[i], out, log);
        sim_sleep_us(100000);
    }
}
