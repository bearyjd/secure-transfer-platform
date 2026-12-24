/*
 * Egress: reassembles transfers from the egress ring and releases a file
 * only when every chunk has arrived and the SHA-256 matches.
 *
 * Spool contract (see docs/CDS-INTEGRATION.md):
 *   <dir>/<transfer-uuid>.pkg     complete and verified; appears atomically
 *   <dir>/.partial/               work in progress; never read this
 * A released file is never replaced. Later content with the same id is
 * ignored if identical and refused, with a log record, if different.
 */
#include "sim.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define SLOTS 32
#define DONE 1024
#ifndef BACKLOG
#define BACKLOG 32768u /* cells, 64 MiB: about ten seconds at 3,200 cells a second */
#endif

struct slot {
    int used, fd, write_failed; /* write_failed: a record was logged */
    uint8_t id[16], sha[32];
    uint64_t total;
    uint32_t count, got, flow_id;
    uint8_t *bitmap;
    uint64_t last_ms;
};

struct done {
    uint8_t id[16], sha[32];
};

static struct slot slots[SLOTS];
static struct done done[DONE];
static unsigned done_next, done_used;
static int dfd, pfd; /* output directory, .partial */
static struct clapet_ring *logr;
static const char *iface_name;

static void part_name(const uint8_t id[16], char out[48])
{
    char u[37];
    sim_uuid_format(id, u);
    snprintf(out, 48, "%s.part", u);
}

static void drop_slot(struct slot *s, const char *why)
{
    char name[48], u[37];

    sim_uuid_format(s->id, u);
    part_name(s->id, name);
    close(s->fd);
    unlinkat(pfd, name, 0);
    free(s->bitmap);
    if (why)
        sim_log(logr, "%s id=%s got=%u of=%u", why, u, s->got, s->count);
    memset(s, 0, sizeof *s);
}

/* A record for the operator. It is not final: ingress repeats every transfer,
 * and a repeat may still complete this one. */
static void log_write_failed(const uint8_t id[16], const char *step, int err)
{
    char u[37];

    sim_uuid_format(id, u);
    sim_log(logr, "write_failed id=%s step=%s reason=%s errno=%d", u, step,
            err == ENOSPC || err == EDQUOT ? "disk_full" : "io_error", err);
}

static int hash_fd(int fd, uint64_t total, uint8_t out[32])
{
    static uint8_t buf[1 << 16];
    struct clapet_sha256 sha;
    uint64_t off = 0;

    clapet_sha256_init(&sha);
    while (off < total) {
        size_t want = total - off < sizeof buf ? (size_t)(total - off) : sizeof buf;
        ssize_t n = pread(fd, buf, want, (off_t)off);
        if (n <= 0) {
            if (n == 0)
                errno = EIO; /* the file is shorter than it was made */
            return -1;
        }
        clapet_sha256_update(&sha, buf, (size_t)n);
        off += (uint64_t)n;
    }
    clapet_sha256_final(&sha, out);
    return 0;
}

static void remember(const uint8_t id[16], const uint8_t sha[32])
{
    memcpy(done[done_next].id, id, 16);
    memcpy(done[done_next].sha, sha, 32);
    done_next = (done_next + 1) % DONE;
    if (done_used < DONE)
        done_used++;
}

static const struct done *find_done(const uint8_t id[16])
{
    for (unsigned i = 0; i < done_used; i++)
        if (!memcmp(done[i].id, id, 16))
            return &done[i];
    return 0;
}

static void finish(struct slot *s)
{
    char u[37], part[48], dst[48], hex[65];
    uint8_t digest[32];

    sim_uuid_format(s->id, u);
    part_name(s->id, part);
    snprintf(dst, sizeof dst, "%s.pkg", u);

    if (fsync(s->fd) < 0 || hash_fd(s->fd, s->total, digest) < 0) {
        log_write_failed(s->id, "verify", errno);
        drop_slot(s, "incomplete reason=write_failed");
        return;
    }
    if (memcmp(digest, s->sha, 32)) {
        drop_slot(s, "corrupt");
        return;
    }
    /* Atomic, and refuses to replace anything already there. */
    if (renameat2(pfd, part, dfd, dst, RENAME_NOREPLACE) < 0) {
        drop_slot(s, "release_failed");
        return;
    }
    fsync(dfd);
    sim_hex(digest, 32, hex);
    sim_log(logr, "delivered id=%s bytes=%llu sha256=%s", u, (unsigned long long)s->total, hex);
    remember(s->id, s->sha);
    close(s->fd);
    free(s->bitmap);
    memset(s, 0, sizeof *s);
}

/* If a file with this id was released by an earlier run, learn its hash so
 * that repeats are ignored and different content is refused, exactly as if
 * this process had delivered it. Returns 1 if such a file exists. */
static int learn_delivered(const uint8_t id[16])
{
    char u[37], dst[48];
    uint8_t existing[32];
    struct stat st;

    sim_uuid_format(id, u);
    snprintf(dst, sizeof dst, "%s.pkg", u);
    int fd = openat(dfd, dst, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return 0;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) ||
        hash_fd(fd, (uint64_t)st.st_size, existing) < 0)
        memset(existing, 0, sizeof existing); /* unreadable: refuse everything for this id */
    close(fd);
    remember(id, existing);
    return 1;
}

static struct slot *open_slot(const struct clapet_chunk_hdr *h, uint32_t flow_id, uint64_t now)
{
    static uint8_t failed_id[16];
    static uint64_t failed_ms;
    static int failed;
    struct slot *s = 0, *oldest = &slots[0];
    char name[48];

    for (int i = 0; i < SLOTS; i++) {
        if (!slots[i].used) {
            s = &slots[i];
            break;
        }
        if (slots[i].last_ms < oldest->last_ms)
            oldest = &slots[i];
    }
    if (!s) {
        drop_slot(oldest, "incomplete reason=evicted");
        s = oldest;
    }
    part_name(h->transfer_id, name);
    unlinkat(pfd, name, 0);
    int fd = openat(pfd, name, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0640);
    if (fd < 0 || ftruncate(fd, (off_t)h->total_len) < 0) {
        int err = errno;
        if (fd >= 0)
            close(fd);
        /* Every chunk of the transfer comes here. */
        if (!failed || memcmp(failed_id, h->transfer_id, 16) || now - failed_ms > 1000) {
            failed = 1;
            failed_ms = now;
            memcpy(failed_id, h->transfer_id, 16);
            log_write_failed(h->transfer_id, "create", err);
        }
        return 0;
    }
    s->bitmap = calloc((h->count + 7u) / 8u, 1);
    if (!s->bitmap) {
        close(fd);
        return 0;
    }
    s->used = 1;
    s->fd = fd;
    memcpy(s->id, h->transfer_id, 16);
    memcpy(s->sha, h->sha256, 32);
    s->total = h->total_len;
    s->count = h->count;
    s->flow_id = flow_id;
    s->last_ms = now;
    return s;
}

static void on_chunk(const struct clapet_msg *m, uint32_t iface, uint64_t now)
{
    static uint64_t conflict_logged_ms;
    struct clapet_chunk_hdr h;
    const struct clapet_flow *f = clapet_policy_find(&clapet_policy, m->flow_id);
    struct slot *s = 0;

    /* The guard already checked all of this. Checking again costs little
     * and means a guard fault cannot make this process misbehave. */
    if (m->kind != CLAPET_KIND_DATA || !f || f->egress != iface ||
        !clapet_chunk_valid(m->payload, m->len))
        return;
    memcpy(&h, m->payload, sizeof h);
    if (h.total_len > f->max_size)
        return;

    const struct done *d = find_done(h.transfer_id);
    if (!d && learn_delivered(h.transfer_id))
        d = find_done(h.transfer_id);
    if (d) {
        if (memcmp(d->sha, h.sha256, 32) && now - conflict_logged_ms > 1000) {
            char u[37];
            conflict_logged_ms = now;
            sim_uuid_format(h.transfer_id, u);
            sim_log(logr, "conflict id=%s reason=different_content_after_delivery action=dropped", u);
        }
        return; /* a repeat of something already released */
    }

    for (int i = 0; i < SLOTS; i++)
        if (slots[i].used && !memcmp(slots[i].id, h.transfer_id, 16))
            s = &slots[i];
    if (s && (s->total != h.total_len || s->flow_id != m->flow_id ||
              memcmp(s->sha, h.sha256, 32))) {
        if (now - conflict_logged_ms > 1000) {
            char u[37];
            conflict_logged_ms = now;
            sim_uuid_format(h.transfer_id, u);
            sim_log(logr, "conflict id=%s reason=different_content_in_progress action=dropped", u);
        }
        return;
    }
    if (!s && !(s = open_slot(&h, m->flow_id, now)))
        return;

    s->last_ms = now;
    if (s->bitmap[h.index / 8] & (1u << (h.index % 8)))
        return;
    uint32_t dl = m->len - CLAPET_CHUNK_HEADER;
    ssize_t written = pwrite(s->fd, m->payload + CLAPET_CHUNK_HEADER, dl,
                             (off_t)((uint64_t)h.index * CLAPET_CHUNK_DATA));
    if (written != (ssize_t)dl) {
        /* A write that stops part way says no more than that it had no room. */
        int err = written < 0 ? errno : ENOSPC;
        if (!s->write_failed) {
            s->write_failed = 1;
            log_write_failed(s->id, "write", err);
        }
        return;
    }
    s->bitmap[h.index / 8] |= (uint8_t)(1u << (h.index % 8));
    if (++s->got == s->count)
        finish(s);
}

static void clear_partials(void)
{
    int fd2 = dup(pfd);
    DIR *d = fd2 < 0 ? 0 : fdopendir(fd2);
    struct dirent *e;

    if (!d)
        return;
    while ((e = readdir(d)) != 0)
        if (e->d_name[0] != '.')
            unlinkat(pfd, e->d_name, 0);
    closedir(d);
}

/*
 * Finishing a file waits for the disk, and the ring does not wait for anyone.
 * So one thread does nothing but copy cells from the ring to private memory,
 * and the other does all the rest. Nothing here is visible outside this
 * process: the sender cannot tell a full backlog from an empty one.
 */
struct held {
    struct held *next;
    uint64_t ms; /* when it was read; never earlier than the cell before it */
    struct clapet_msg msg;
};

static struct {
    pthread_mutex_t lock;
    pthread_cond_t filled;
    struct held *first, *last, *free;
    struct held *pool;
    unsigned fresh;            /* cells of the pool used so far */
    uint64_t lost, dropped;    /* missed in the ring; read with no room left */
} backlog = { .lock = PTHREAD_MUTEX_INITIALIZER };

static struct held *backlog_room(void)
{
    struct held *h;

    pthread_mutex_lock(&backlog.lock);
    h = backlog.free;
    if (h)
        backlog.free = h->next;
    else if (backlog.fresh < BACKLOG)
        h = &backlog.pool[backlog.fresh++];
    pthread_mutex_unlock(&backlog.lock);
    return h;
}

static void *read_ring(void *arg)
{
    static struct held spare; /* takes the cells there is no room for */
    const struct clapet_ring *in = arg;
    struct clapet_reader rd = { 0, 0 };
    struct held *h = 0;

    for (;;) {
        int progress = 0;

        for (int burst = 0; burst < 256; burst++) {
            if (!h)
                h = backlog_room();
            struct held *to = h ? h : &spare;
            enum clapet_ring_result r = clapet_ring_get(in, &rd, &to->msg);
            if (r == CLAPET_RING_EMPTY)
                break;
            progress = 1;
            pthread_mutex_lock(&backlog.lock);
            backlog.lost = rd.lost;
            if (r == CLAPET_RING_OK && !h) {
                backlog.dropped++;
            } else if (r == CLAPET_RING_OK) {
                h->ms = sim_now_ms();
                h->next = 0;
                if (backlog.first)
                    backlog.last->next = h;
                else
                    backlog.first = h;
                backlog.last = h;
                h = 0;
                pthread_cond_signal(&backlog.filled);
            }
            pthread_mutex_unlock(&backlog.lock);
        }
        if (!progress)
            sim_sleep_us(200);
    }
    return 0;
}

/* The next cell, or a null pointer if none came for a second. *now is the time
 * the cell was read, so that a transfer does not time out while its cells wait
 * here. */
static struct held *backlog_take(uint64_t *now, uint64_t *lost, uint64_t *dropped)
{
    struct held *h;
    struct timespec until;

    clock_gettime(CLOCK_MONOTONIC, &until);
    until.tv_sec++;
    pthread_mutex_lock(&backlog.lock);
    while (!backlog.first &&
           pthread_cond_timedwait(&backlog.filled, &backlog.lock, &until) == 0)
        ;
    h = backlog.first;
    if (h)
        backlog.first = h->next;
    *now = h ? h->ms : sim_now_ms();
    *lost = backlog.lost;
    *dropped = backlog.dropped;
    pthread_mutex_unlock(&backlog.lock);
    return h;
}

static void backlog_give_back(struct held *h)
{
    pthread_mutex_lock(&backlog.lock);
    h->next = backlog.free;
    backlog.free = h;
    pthread_mutex_unlock(&backlog.lock);
}

static int backlog_start(const struct clapet_ring *in)
{
    pthread_condattr_t attr;
    pthread_t reader;

    /* Memory is taken as it is first used. */
    void *pool = mmap(0, BACKLOG * sizeof *backlog.pool, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pool == MAP_FAILED)
        return -1;
    backlog.pool = pool;
    if (pthread_condattr_init(&attr) || pthread_condattr_setclock(&attr, CLOCK_MONOTONIC) ||
        pthread_cond_init(&backlog.filled, &attr))
        return -1;
    return pthread_create(&reader, 0, read_ring, (void *)in) ? -1 : 0;
}

int role_egress(uint32_t iface, const char *dir, const struct clapet_ring *in,
                struct clapet_ring *log, unsigned partial_timeout_s)
{
    char path[4096];
    uint64_t last_sweep = sim_now_ms(), reported_lost = 0, reported_dropped = 0;

    logr = log;
    iface_name = clapet_policy.egress_names[iface];
    const char *subs[] = { "", "/.partial" };
    for (int s = 0; s < 2; s++) {
        snprintf(path, sizeof path, "%s%s", dir, subs[s]);
        if (sim_mkdir_p(path) < 0)
            return 1;
    }
    dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    snprintf(path, sizeof path, "%s/.partial", dir);
    pfd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0 || pfd < 0)
        return 1;
    clear_partials(); /* nothing half-received survives a restart */
    if (backlog_start(in) < 0)
        return 1;
    sim_log(log, "ready");

    for (;;) {
        uint64_t now, lost, dropped;
        struct held *h = backlog_take(&now, &lost, &dropped);

        if (h) {
            on_chunk(&h->msg, iface, now);
            backlog_give_back(h);
        }
        if (now - last_sweep >= 1000) {
            last_sweep = now;
            for (int i = 0; i < SLOTS; i++)
                if (slots[i].used && now - slots[i].last_ms > (uint64_t)partial_timeout_s * 1000u)
                    drop_slot(&slots[i], "incomplete reason=timeout");
            if (lost != reported_lost) {
                reported_lost = lost;
                sim_log(log, "ring=%s lost=%llu", iface_name, (unsigned long long)lost);
            }
            if (dropped != reported_dropped) {
                reported_dropped = dropped;
                sim_log(log, "backlog=%s lost=%llu", iface_name, (unsigned long long)dropped);
            }
        }
    }
}
