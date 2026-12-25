/*
 * Ingress: takes complete files from a spool directory and writes them to
 * the ingress ring as chunks. Untrusted: the guard re-checks everything.
 *
 * Spool contract (see docs/CDS-INTEGRATION.md):
 *   <dir>/<flow-name>/<transfer-uuid>.pkg   written elsewhere, then renamed in
 *   <dir>/<flow-name>/sent/                 moved here once fully written to the ring,
 *                                           unless another file has taken its name
 *   <dir>/<flow-name>/rejected/             moved here if it cannot be sent whole
 * The flow's directory, sent/ and rejected/ must be directories, not links, and
 * no flow's sent/ or rejected/ may be the directory of a flow.
 * A file that can be neither moved nor removed stops its flow until it can be, or
 * until it is gone. It is not sent again meanwhile. A file that cannot be read
 * before any of it is sent stays where it is.
 * "sent" means submitted to the one-way path. It never means delivered.
 *
 * Flows take turns cell by cell, so a backlog in one does not hold up another.
 * Within a flow, files go one after the other, all passes of one before the
 * next.
 */
#include "sim.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define RESCAN_NS 100000000u
#define HASH_BYTES 65536u /* read at a time */

/* One flow of this interface and the file it is sending, if any. */
struct source {
    const struct clapet_flow *flow;
    int dfd;
    DIR *dir;            /* open while a scan is under way */
    uint64_t rescan_ns;  /* not before this */
    int found;           /* whether the last look found a file */
    int data;            /* whether there is a file to send; its bytes are read from pin */
    char name[41];
    dev_t dev; /* with ino: which file has been opened under name */
    ino_t ino;
    uint8_t id[16], digest[32];
    uint64_t total;
    uint32_t count, pass, index;
    int pin;              /* open file while data or stuck is set: keeps its inode number */
    const char *stuck;    /* "sent" or "rejected": where stuck_name could not be moved */
    char stuck_name[256];
    struct {
        uint32_t files;
        uint64_t sum; /* over the names, to notice a change */
        char name[81];
        int err;
    } unread;         /* files that this scan could not read */
    uint64_t unread_logged; /* unread.sum of the last record */
    uint64_t next_ns, interval_ns; /* when the next cell is due; pace of the flow */
};

static struct source sources[CLAPET_MAX_FLOWS];
static uint32_t n_sources;

static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

static void sleep_until(uint64_t ns)
{
    struct timespec ts = { (time_t)(ns / 1000000000u), (long)(ns % 1000000000u) };
    clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, 0);
}

static int same_file(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}

/* Opens sent/ or rejected/ of the flow. Neither a link there nor the directory
 * of a flow will do: that flow would send the file as its own. */
static int open_sub(const struct source *s, const char *sub)
{
    struct stat a, b;
    int fd = openat(s->dfd, sub, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int ok = fd >= 0 && fstat(fd, &a) == 0;

    for (uint32_t i = 0; ok && i < n_sources; i++)
        ok = fstat(sources[i].dfd, &b) == 0 && !same_file(&a, &b);
    if (!ok && fd >= 0)
        close(fd);
    return ok ? fd : -1;
}

static void set_stuck(struct source *s, const char *name, const char *sub, int err,
                      struct clapet_ring *log)
{
    if (s->stuck)
        return; /* logged already */
    if (!s->data) {
        s->pin = openat(s->dfd, name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
        if (s->pin < 0)
            return; /* gone */
    }
    s->stuck = sub;
    snprintf(s->stuck_name, sizeof s->stuck_name, "%s", name);
    sim_log(log, "stuck flow=%s name=%.80s dir=%s errno=%d", s->flow->name, name, sub, err);
}

/* Moves a file from the flow's directory to sub, or removes it if that fails. If
 * that fails too, the flow is stuck. */
static void move_to(struct source *s, const char *name, const char *sub,
                    struct clapet_ring *log)
{
    struct stat a, b;
    int moved = 0, to = open_sub(s, sub);

    if (to >= 0) {
        /* If both names are links to one file, rename does nothing and succeeds.
         * The file is there already, so only its name in the spool goes. */
        if (fstatat(s->dfd, name, &a, AT_SYMLINK_NOFOLLOW) == 0 &&
            fstatat(to, name, &b, AT_SYMLINK_NOFOLLOW) == 0 && same_file(&a, &b))
            moved = unlinkat(s->dfd, name, 0) == 0;
        else
            moved = renameat(s->dfd, name, to, name) == 0;
        close(to);
    }
    if (moved)
        return;
    if (unlinkat(s->dfd, name, 0) == 0)
        sim_log(log, "not_kept flow=%s name=%.80s dir=%s", s->flow->name, name, sub);
    else if (errno != ENOENT)
        set_stuck(s, name, sub, errno, log);
}

/* Tries again to move the file the flow is stuck on. Returns 1 if the flow can go
 * on: the file is moved or gone, or another one has taken its name. */
static int unstick(struct source *s, struct clapet_ring *log)
{
    struct stat a, b;

    for (int tried = 0; tried < 2; tried++) {
        if (fstat(s->pin, &a) < 0)
            return 0;
        if (fstatat(s->dfd, s->stuck_name, &b, AT_SYMLINK_NOFOLLOW) < 0) {
            if (errno != ENOENT)
                return 0;
            break;
        }
        if (!same_file(&a, &b))
            break;
        if (tried)
            return 0;
        move_to(s, s->stuck_name, s->stuck, log);
    }
    sim_log(log, "unstuck flow=%s name=%.80s", s->flow->name, s->stuck_name);
    close(s->pin);
    s->stuck = 0;
    return 1;
}

static void add_unread(struct source *s, const char *name, int err)
{
    uint64_t h = 14695981039346656037u; /* FNV-1a */

    if (err == ENOENT)
        return; /* taken back by the submitter */
    for (const char *c = name; *c; c++)
        h = (h ^ (uint8_t)*c) * 1099511628211u;
    s->unread.files++;
    s->unread.sum += h;
    s->unread.err = err;
    snprintf(s->unread.name, sizeof s->unread.name, "%.80s", name);
}

/* At the end of a scan. One record for all files, and only if they have changed,
 * so that they cannot fill the log. */
static void log_unread(struct source *s, struct clapet_ring *log)
{
    if (s->unread.files && s->unread.sum != s->unread_logged)
        sim_log(log, "unreadable flow=%s files=%u name=%s errno=%d", s->flow->name,
                s->unread.files, s->unread.name, s->unread.err);
    s->unread_logged = s->unread.files ? s->unread.sum : 0;
    memset(&s->unread, 0, sizeof s->unread);
}

/* Fills buf from the open file. Returns -1 if it cannot, with errno 0 if the file
 * ends too early. The file is read, not mapped: a submitter that cuts a mapped
 * file short stops this process, and with it every flow. */
static int read_at(const struct source *s, uint8_t *buf, size_t len, uint64_t at)
{
    while (len) {
        ssize_t n = pread(s->pin, buf, len, (off_t)at);
        if (n <= 0) {
            if (n == 0)
                errno = 0;
            return -1;
        }
        buf += n;
        len -= (size_t)n;
        at += (uint64_t)n;
    }
    return 0;
}

static int hash_file(struct source *s)
{
    static uint8_t buf[HASH_BYTES];
    struct clapet_sha256 sha;

    clapet_sha256_init(&sha);
    for (uint64_t at = 0; at < s->total;) {
        size_t n = s->total - at < sizeof buf ? (size_t)(s->total - at) : sizeof buf;
        if (read_at(s, buf, n, at) < 0)
            return -1;
        clapet_sha256_update(&sha, buf, n);
        at += n;
    }
    clapet_sha256_final(&sha, s->digest);
    return 0;
}

/* Ends the work on the open file: it goes to sub. */
static void finish(struct source *s, const char *sub, struct clapet_ring *log)
{
    struct stat st;

    /* Another file may have been renamed to this name meanwhile. It has not been
     * sent, so it stays for the next scan. */
    if (fstatat(s->dfd, s->name, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (st.st_dev == s->dev && st.st_ino == s->ino)
            move_to(s, s->name, sub, log);
        else
            sim_log(log, "replaced flow=%s id=%.36s", s->flow->name, s->name);
    } else if (errno != ENOENT) {
        set_stuck(s, s->name, sub, errno, log);
    }
    /* Only now: the open file keeps the inode number from being used again. */
    if (!s->stuck)
        close(s->pin);
    s->data = 0;
}

static void close_file(struct source *s, struct clapet_ring *log)
{
    char hex[65];

    sim_hex(s->digest, 32, hex);
    sim_log(log, "submitted flow=%s id=%.36s bytes=%llu chunks=%u repeat=%u sha256=%s",
            s->flow->name, s->name, (unsigned long long)s->total, s->count, s->pass, hex);
    finish(s, "sent", log);
}

/* The rest of the open file cannot be read. After a whole pass it may still
 * arrive, so then it counts as submitted, not as rejected. */
static void cut_short(struct source *s, int err, struct clapet_ring *log)
{
    if (s->pass) {
        sim_log(log, "cut_short flow=%s id=%.36s errno=%d", s->flow->name, s->name, err);
        close_file(s, log);
        return;
    }
    sim_log(log, "rejected flow=%s id=%.36s reason=cut_short errno=%d", s->flow->name, s->name,
            err);
    finish(s, "rejected", log);
}

/* Makes this the file the flow sends. If it cannot be sent, s->data stays 0. */
static void open_file(struct source *s, const char *name, struct clapet_ring *log)
{
    const struct clapet_flow *f = s->flow;
    int dfd = s->dfd;
    struct stat st;

    if (sim_uuid_parse(name, s->id) < 0) {
        sim_log(log, "rejected flow=%s name=%.80s reason=bad_name", f->name, name);
        move_to(s, name, "rejected", log);
        return;
    }
    /* O_NONBLOCK: a pipe may have taken the name since the scan looked at it. */
    int fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        add_unread(s, name, errno);
        return;
    }
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        (uint64_t)st.st_size > f->max_size) {
        close(fd);
        sim_log(log, "rejected flow=%s id=%.36s reason=size", f->name, name);
        move_to(s, name, "rejected", log);
        return;
    }

    snprintf(s->name, sizeof s->name, "%s", name);
    s->dev = st.st_dev;
    s->ino = st.st_ino;
    s->data = 1;
    s->pin = fd;
    s->total = (uint64_t)st.st_size;
    s->count = (uint32_t)clapet_chunk_count(s->total);
    s->pass = s->index = 0;
    if (hash_file(s) == 0)
        return;
    if (errno == 0) {
        cut_short(s, 0, log);
        return;
    }
    add_unread(s, name, errno);
    close(fd);
    s->data = 0;
}

/* Sends the next cell of the open file, which is closed after the last one or if
 * it cannot be read. */
static void send_cell(struct source *s, struct clapet_ring *out, struct clapet_ring *log)
{
    uint8_t payload[CLAPET_CELL_PAYLOAD], data[CLAPET_CHUNK_DATA];
    uint32_t dl = clapet_chunk_data_len(s->total, s->index);

    if (read_at(s, data, dl, (uint64_t)s->index * CLAPET_CHUNK_DATA) < 0) {
        cut_short(s, errno, log);
        return;
    }
    uint32_t len = clapet_chunk_build(payload, s->id, s->total, s->index, s->digest, data, dl);
    clapet_ring_put(out, CLAPET_KIND_DATA, s->flow->id, payload, len);
    if (++s->index == s->count) {
        s->index = 0;
        if (++s->pass == s->flow->repeat)
            close_file(s, log);
    }
}

/* Goes on with the scan of the flow's directory up to the next file, which is
 * opened or rejected. Returns 0 if there was none: the scan is over. */
static int next_file(struct source *s, struct clapet_ring *log)
{
    struct dirent *e;

    if (!s->dir) {
        int fd2 = dup(s->dfd);
        s->dir = fd2 < 0 ? 0 : fdopendir(fd2);
        if (!s->dir) {
            if (fd2 >= 0)
                close(fd2);
            return 0;
        }
        rewinddir(s->dir);
    }
    while ((e = readdir(s->dir)) != 0) {
        size_t n = strlen(e->d_name);
        struct stat st;

        if (e->d_name[0] == '.' || (n > 4 && !strcmp(e->d_name + n - 4, ".tmp")))
            continue; /* a writer's temporary file */
        if (fstatat(s->dfd, e->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
            if (strcmp(e->d_name, "sent") && strcmp(e->d_name, "rejected"))
                add_unread(s, e->d_name, errno);
            continue;
        }
        if (S_ISDIR(st.st_mode))
            continue;
        if (!S_ISREG(st.st_mode) || n != 40 || strcmp(e->d_name + 36, ".pkg")) {
            sim_log(log, "rejected flow=%s name=%.80s reason=bad_name", s->flow->name, e->d_name);
            move_to(s, e->d_name, "rejected", log);
            return 1;
        }
        open_file(s, e->d_name, log);
        return 1;
    }
    closedir(s->dir);
    s->dir = 0;
    log_unread(s, log);
    return 0;
}

/* As next_file, but nothing is looked for while the flow is stuck. */
static int look(struct source *s, struct clapet_ring *log)
{
    return (!s->stuck || unstick(s, log)) && next_file(s, log);
}

/* Looks for the next file of a flow that has none, and says when to look again.
 * After a file that is as long as it took to find and hash it, once for each other
 * flow that has files, or submitters that spoil their files after that work would leave another
 * flow no time. Sending a whole file usually takes longer, so then it is no delay. */
static void find_file(struct source *s, struct clapet_ring *log)
{
    uint64_t from = now_ns(), others = 0;

    s->found = look(s, log);
    uint64_t now = now_ns();
    for (uint32_t i = 0; i < n_sources; i++)
        others += &sources[i] != s && sources[i].found;
    s->rescan_ns = now + (s->found ? (now - from) * others : RESCAN_NS);
}

/* When the first of the flows is to be looked at again. */
static uint64_t wake_ns(void)
{
    uint64_t first = UINT64_MAX;

    for (uint32_t i = 0; i < n_sources; i++)
        if (sources[i].rescan_ns < first)
            first = sources[i].rescan_ns;
    return first;
}

/* To stderr: the audit log may be stopped before it has read a record. */
static int not_started(const char *flow)
{
    fprintf(stderr, "clapet-sim: not started: no directory for flow %s, or it is a link\n", flow);
    return 1;
}

int role_ingress(uint32_t iface, const char *dir, struct clapet_ring *out,
                 struct clapet_ring *log)
{
    const struct clapet_policy *p = &clapet_policy;
    uint64_t link_ns = 0, link_interval_ns = UINT64_MAX; /* the ring's next turn; its pace */
    char path[4096];

    for (uint32_t i = 0; i < p->n_flows; i++) {
        if (p->flows[i].ingress != iface)
            continue;
        const char *subs[] = { "", "/sent", "/rejected" };
        for (int s = 0; s < 3; s++) {
            snprintf(path, sizeof path, "%s/%s%s", dir, p->flows[i].name, subs[s]);
            if (sim_mkdir_p(path) < 0)
                return not_started(p->flows[i].name);
        }
        snprintf(path, sizeof path, "%s/%s", dir, p->flows[i].name);
        struct source *s = &sources[n_sources];
        s->flow = &p->flows[i];
        s->dfd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (s->dfd < 0)
            return not_started(s->flow->name);
        n_sources++;
        /* Stay under the guard's rate limit; the guard enforces it regardless.
         * All flows together stay at the pace of the fastest, so the ring laps
         * no sooner than with one flow sending. */
        s->interval_ns = 1000000000u / ((uint64_t)s->flow->rate * 8u / 10u + 1u);
        if (s->interval_ns < link_interval_ns)
            link_interval_ns = s->interval_ns;
    }
    sim_log(log, "ready");
    for (;;) {
        struct source *turn = 0;
        int scanned = 0;

        for (uint32_t i = 0; i < n_sources; i++) {
            struct source *s = &sources[i];
            if (s->data || now_ns() < s->rescan_ns)
                continue;
            scanned = 1;
            find_file(s, log);
        }
        /* Work on files takes time. Start again from now, or every flow would
         * send what it is behind in one burst. */
        if (scanned && link_ns < now_ns())
            link_ns = now_ns();

        for (uint32_t i = 0; i < n_sources; i++)
            if (sources[i].data && (!turn || sources[i].next_ns < turn->next_ns))
                turn = &sources[i];
        if (!turn) {
            sleep_until(wake_ns());
            continue;
        }
        uint64_t due = turn->next_ns > link_ns ? turn->next_ns : link_ns;
        uint64_t look_ns = now_ns() + RESCAN_NS;
        if (due > look_ns) { /* a slow flow; look at the others meanwhile */
            sleep_until(look_ns);
            continue;
        }
        sleep_until(due);
        send_cell(turn, out, log);
        turn->next_ns = due + turn->interval_ns;
        link_ns = due + link_interval_ns;
        if (!turn->data)
            link_ns = now_ns() > link_ns ? now_ns() : link_ns;
    }
}
