/*
 * Where ingress puts a file that it has sent or refused. If sent/ or rejected/
 * led to the directory of another flow, that flow would send the file as its
 * own. The functions of ingress are called directly, so nothing here depends on
 * when a scan happens.
 */
#include "sim.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;
#define CHECK(cond) do { if (!(cond)) { failures++; \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)

static char last_log[512];
static int records;

static void test_log(struct clapet_ring *log, const char *fmt, ...)
{
    va_list ap;

    (void)log;
    records++;
    va_start(ap, fmt);
    vsnprintf(last_log, sizeof last_log, fmt, ap);
    va_end(ap);
}

/* The faults of a directory or file without permission, for any user, root too. */
static int no_write, no_read, no_search;
static int bad_disk;
static const char *cut_at_read; /* a file to cut to one byte just before the next read */

static int test_unlinkat(int dfd, const char *name, int flags)
{
    if (no_write) {
        errno = EACCES;
        return -1;
    }
    return unlinkat(dfd, name, flags);
}

static int test_renameat(int from, const char *a, int to, const char *b)
{
    if (no_write) {
        errno = EACCES;
        return -1;
    }
    return renameat(from, a, to, b);
}

static int test_openat(int dfd, const char *name, int flags)
{
    if (no_read && !(flags & O_PATH)) {
        errno = EACCES;
        return -1;
    }
    return openat(dfd, name, flags);
}

static int test_fstatat(int dfd, const char *name, struct stat *st, int flags)
{
    if (no_search) {
        errno = EACCES;
        return -1;
    }
    return fstatat(dfd, name, st, flags);
}

static uint64_t clock_ns, read_ns; /* the time, and what a read adds to it */

static int test_clock(clockid_t id, struct timespec *ts)
{
    (void)id;
    ts->tv_sec = (time_t)(clock_ns / 1000000000u);
    ts->tv_nsec = (long)(clock_ns % 1000000000u);
    return 0;
}

static ssize_t test_pread(int fd, void *buf, size_t len, off_t at)
{
    clock_ns += read_ns;
    if (bad_disk) {
        errno = EIO;
        return -1;
    }
    if (cut_at_read) {
        CHECK(truncate(cut_at_read, 1) == 0);
        cut_at_read = 0;
    }
    return pread(fd, buf, len, at);
}

#define sim_log test_log
#define pread test_pread
#define clock_gettime test_clock
#define fstatat test_fstatat
#define unlinkat test_unlinkat
#define renameat test_renameat
#define openat test_openat
#include "../sim/ingress.c"
#undef pread
#undef clock_gettime

#define NAME "00000000-0000-4000-8000-000000000001.pkg"
#define OTHER "00000000-0000-4000-8000-000000000002.pkg"

static int write_file(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    ssize_t n = fd < 0 ? -1 : write(fd, text, strlen(text));

    if (fd >= 0)
        close(fd);
    return n == (ssize_t)strlen(text) ? 0 : -1;
}

static int holds(const char *path, const char *text)
{
    char buf[64] = "";
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    ssize_t n = fd < 0 ? -1 : read(fd, buf, sizeof buf - 1);

    if (fd >= 0)
        close(fd);
    return n >= 0 && !strcmp(buf, text);
}

static int absent(const char *path)
{
    struct stat st;
    return lstat(path, &st) < 0 && errno == ENOENT;
}

static void open_flows(void)
{
    static const struct clapet_flow high = { .name = "high" }, low = { .name = "low" };

    CHECK(mkdir("high", 0700) == 0 && mkdir("low", 0700) == 0);
    sources[0].flow = &high;
    sources[0].dfd = open("high", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    sources[1].flow = &low;
    sources[1].dfd = open("low", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    CHECK(sources[0].dfd >= 0 && sources[1].dfd >= 0);
    n_sources = 2;
}

static void close_flows(void)
{
    close(sources[0].dfd);
    close(sources[1].dfd);
    memset(sources, 0, sizeof sources);
    n_sources = 0;
    CHECK(system("rm -rf high low") == 0);
}

static void test_move(const char *sub)
{
    char dir[32], kept[128], record[160];

    snprintf(dir, sizeof dir, "high/%s", sub);
    snprintf(kept, sizeof kept, "%s/%s", dir, NAME);
    snprintf(record, sizeof record, "not_kept flow=high name=%s dir=%s", NAME, sub);

    /* A directory: the file is moved, and replaces one of the same name. */
    open_flows();
    CHECK(mkdir(dir, 0700) == 0);
    for (int i = 0; i < 2; i++) {
        last_log[0] = 0;
        CHECK(write_file("high/" NAME, i ? "second" : "first") == 0);
        move_to(&sources[0], NAME, sub, 0);
        CHECK(absent("high/" NAME) && holds(kept, i ? "second" : "first") && !last_log[0]);
    }
    /* A second link to the file that is there already. */
    CHECK(link(kept, "high/" NAME) == 0);
    move_to(&sources[0], NAME, sub, 0);
    CHECK(absent("high/" NAME) && holds(kept, "second") && !last_log[0]);
    /* The file is gone already: nothing to say about it. */
    move_to(&sources[0], NAME, sub, 0);
    CHECK(holds(kept, "second") && !last_log[0]);
    close_flows();

    /* Nothing there. */
    open_flows();
    CHECK(write_file("high/" NAME, "x") == 0);
    move_to(&sources[0], NAME, sub, 0);
    CHECK(absent("high/" NAME) && !strcmp(last_log, record));
    close_flows();

    /* A link to the directory of the other flow. */
    last_log[0] = 0;
    open_flows();
    CHECK(symlink("../low", dir) == 0 && write_file("high/" NAME, "x") == 0);
    move_to(&sources[0], NAME, sub, 0);
    CHECK(absent("high/" NAME) && absent("low/" NAME) && !strcmp(last_log, record));
    close_flows();

    /* A link to any other directory. */
    last_log[0] = 0;
    open_flows();
    CHECK(mkdir("low/sent", 0700) == 0 && symlink("../low/sent", dir) == 0);
    CHECK(write_file("high/" NAME, "x") == 0);
    move_to(&sources[0], NAME, sub, 0);
    CHECK(absent("high/" NAME) && absent("low/sent/" NAME) && !strcmp(last_log, record));
    close_flows();

    /* The directory of the other flow itself, which that flow still has open. */
    last_log[0] = 0;
    open_flows();
    CHECK(rename("low", dir) == 0 && write_file("high/" NAME, "x") == 0);
    move_to(&sources[0], NAME, sub, 0);
    CHECK(absent("high/" NAME) && absent(kept) && !strcmp(last_log, record));
    close_flows();
}

static int open_files(void)
{
    int n = 0;
    for (int fd = 0; fd < 256; fd++)
        n += fcntl(fd, F_GETFD) >= 0;
    return n;
}

/* A scan up to its end; returns how many files were found ready to send. */
static int scan(struct source *s)
{
    int ready = 0;

    while (next_file(s, 0))
        if (s->data) {
            ready++;
            close_file(s, 0);
        }
    return ready;
}

static void test_stuck(void)
{
    static const struct clapet_flow flow = { .name = "high", .max_size = 100, .repeat = 1 };
    struct source *s = &sources[0];
    int files = open_files();

    open_flows();
    s->flow = &flow;
    CHECK(mkdir("high/sent", 0700) == 0 && mkdir("high/rejected", 0700) == 0);

    /* A file that has been sent stays, is logged once, and is moved later. */
    CHECK(write_file("high/" NAME, "first") == 0);
    no_write = 1;
    CHECK(scan(s) == 1 && s->stuck);
    CHECK(!strcmp(last_log, "stuck flow=high name=" NAME " dir=sent errno=13"));
    records = 0;
    CHECK(!unstick(s, 0) && !unstick(s, 0) && records == 0 && holds("high/" NAME, "first"));
    /* Nothing else of the flow is sent meanwhile. */
    CHECK(write_file("high/" OTHER, "other") == 0);
    CHECK(!look(s, 0) && !look(s, 0) && !s->data && records == 0);
    CHECK(unlink("high/" OTHER) == 0);
    no_write = 0;
    CHECK(unstick(s, 0) && !s->stuck && holds("high/sent/" NAME, "first") && absent("high/" NAME));
    CHECK(!strcmp(last_log, "unstuck flow=high name=" NAME) && scan(s) == 0);

    /* Another file under the same name has not been sent: it is not moved. */
    CHECK(write_file("high/" NAME, "second") == 0);
    no_write = 1;
    CHECK(scan(s) == 1 && s->stuck);
    CHECK(write_file("high/new.tmp", "third") == 0 && rename("high/new.tmp", "high/" NAME) == 0);
    CHECK(unstick(s, 0) && !s->stuck && holds("high/" NAME, "third"));
    no_write = 0;
    CHECK(scan(s) == 1 && holds("high/sent/" NAME, "third"));

    /* The submitter takes the file back. */
    CHECK(write_file("high/" NAME, "fourth") == 0);
    no_write = 1;
    CHECK(scan(s) == 1 && s->stuck && unlink("high/" NAME) == 0 && unstick(s, 0) && !s->stuck);

    /* The directory cannot be searched when the file has been sent. */
    no_write = 0;
    CHECK(write_file("high/" NAME, "fifth") == 0 && next_file(s, 0) == 1 && s->data);
    no_search = 1;
    close_file(s, 0);
    CHECK(s->stuck && !look(s, 0));
    no_search = 0;
    CHECK(unstick(s, 0) && holds("high/sent/" NAME, "fifth") && scan(s) == 0);
    no_write = 1;

    /* A file that is refused, here a link that leads nowhere. */
    CHECK(symlink("nowhere", "high/bad") == 0);
    CHECK(next_file(s, 0) == 1 && s->stuck);
    CHECK(!strcmp(last_log, "stuck flow=high name=bad dir=rejected errno=13"));
    records = 0;
    CHECK(!unstick(s, 0) && records == 0);
    no_write = 0;
    CHECK(unstick(s, 0) && absent("high/bad") && !absent("high/rejected/bad"));
    if (s->dir)
        closedir(s->dir);
    close_flows();
    CHECK(open_files() == files);
}

static void test_unreadable(void)
{
    static const struct clapet_flow flow = { .name = "high", .max_size = 100, .repeat = 1 };
    struct source *s = &sources[0];

    open_flows();
    s->flow = &flow;
    CHECK(mkdir("high/sent", 0700) == 0 && write_file("high/" NAME, "first") == 0);
    records = 0;
    no_read = 1;
    CHECK(scan(s) == 0 && scan(s) == 0 && records == 1 && holds("high/" NAME, "first"));
    CHECK(!strcmp(last_log, "unreadable flow=high files=1 name=" NAME " errno=13"));
    /* One more, and one less. */
    CHECK(link("high/" NAME, "high/" OTHER) == 0);
    CHECK(scan(s) == 0 && scan(s) == 0 && records == 2 && strstr(last_log, " files=2 "));
    CHECK(unlink("high/" OTHER) == 0);
    CHECK(scan(s) == 0 && scan(s) == 0 && records == 3 && strstr(last_log, " files=1 "));
    no_read = 0;
    CHECK(scan(s) == 1 && holds("high/sent/" NAME, "first"));
    /* A file that is gone before it is opened is not one of them. */
    add_unread(s, NAME, ENOENT);
    CHECK(s->unread.files == 0);
    /* The same fault later is a new one. */
    CHECK(rename("high/sent/" NAME, "high/" NAME) == 0);
    records = 0;
    no_read = 1;
    CHECK(scan(s) == 0 && scan(s) == 0 && records == 1);
    no_read = 0;
    close_flows();
}

#define CUT_CHUNKS 3u
static struct clapet_ring ring;

/* The cells written to the ring so far. */
static uint64_t cells(void)
{
    return atomic_load(&ring.write_seq);
}

/* The next look at the directory starts from its beginning. */
static void new_scan(struct source *s)
{
    if (s->dir)
        closedir(s->dir);
    s->dir = 0;
}

/* Puts a file of CUT_CHUNKS chunks in the spool and opens it for sending. */
static void open_large(struct source *s)
{
    CHECK(write_file("high/" NAME, "x") == 0);
    CHECK(truncate("high/" NAME, CUT_CHUNKS * CLAPET_CHUNK_DATA) == 0);
    new_scan(s);
    CHECK(next_file(s, 0) == 1 && s->data);
}

/* A file that the submitter cuts short, or that cannot be read to its end, costs
 * only itself. */
static void test_cut_short(void)
{
    static const struct clapet_flow flow = { .name = "high", .max_size = 100000, .repeat = 2 };
    struct source *s = &sources[0];
    int files = open_files();

    open_flows();
    s->flow = &flow;
    CHECK(mkdir("high/sent", 0700) == 0 && mkdir("high/rejected", 0700) == 0);

    /* Whole: every cell of both passes, and no more. */
    uint64_t before = cells();
    open_large(s);
    for (uint32_t i = 0; i < 2 * CUT_CHUNKS; i++) {
        CHECK(s->data);
        send_cell(s, &ring, 0);
    }
    CHECK(!s->data && cells() == before + 2 * CUT_CHUNKS && !absent("high/sent/" NAME));
    CHECK(strstr(last_log, "submitted ") && strstr(last_log, " chunks=3 repeat=2 "));
    CHECK(unlink("high/sent/" NAME) == 0);

    /* In the first pass: rejected, and no cell is made up. */
    open_large(s);
    send_cell(s, &ring, 0);
    before = cells();
    CHECK(truncate("high/" NAME, 0) == 0);
    send_cell(s, &ring, 0);
    CHECK(!s->data && cells() == before && absent("high/" NAME) && absent("high/sent/" NAME));
    CHECK(!absent("high/rejected/" NAME) && strstr(last_log, " reason=cut_short errno=0"));

    /* In the middle of a chunk. */
    open_large(s);
    send_cell(s, &ring, 0);
    before = cells();
    CHECK(truncate("high/" NAME, CLAPET_CHUNK_DATA + 1) == 0);
    send_cell(s, &ring, 0);
    CHECK(!s->data && cells() == before && !absent("high/rejected/" NAME));

    /* In the second pass: the first may arrive, so it is not called rejected. */
    CHECK(unlink("high/rejected/" NAME) == 0);
    open_large(s);
    for (uint32_t i = 0; i < CUT_CHUNKS; i++)
        send_cell(s, &ring, 0);
    CHECK(s->data && truncate("high/" NAME, 0) == 0);
    records = 0;
    send_cell(s, &ring, 0);
    CHECK(!s->data && !absent("high/sent/" NAME) && absent("high/rejected/" NAME));
    CHECK(records == 2 && strstr(last_log, "submitted ") && strstr(last_log, " repeat=1 "));

    /* Another file has taken the name: that one stays. */
    open_large(s);
    CHECK(truncate("high/" NAME, 0) == 0 && write_file("high/new.tmp", "new") == 0);
    CHECK(rename("high/new.tmp", "high/" NAME) == 0);
    send_cell(s, &ring, 0);
    CHECK(!s->data && holds("high/" NAME, "new") && absent("high/rejected/" NAME));
    CHECK(strstr(last_log, "replaced ") && unlink("high/" NAME) == 0);

    /* Before it is hashed. */
    CHECK(write_file("high/" NAME, "some text") == 0);
    cut_at_read = "high/" NAME;
    new_scan(s);
    CHECK(scan(s) == 0 && !cut_at_read && holds("high/rejected/" NAME, "s"));

    /* A disk fault while it is sent, and one before. */
    open_large(s);
    bad_disk = 1;
    before = cells();
    send_cell(s, &ring, 0);
    CHECK(!s->data && cells() == before && !absent("high/rejected/" NAME));
    CHECK(strstr(last_log, " reason=cut_short errno=5"));
    CHECK(write_file("high/" NAME, "first") == 0);
    new_scan(s);
    CHECK(scan(s) == 0 && holds("high/" NAME, "first") && strstr(last_log, "unreadable "));
    bad_disk = 0;
    CHECK(scan(s) == 1 && holds("high/sent/" NAME, "first"));
    close_flows();
    CHECK(open_files() == files);
}

/* The hash covers the whole file, which is read in parts. */
static void test_hash(void)
{
    static const struct clapet_flow flow = { .name = "high", .max_size = 1000000, .repeat = 1 };
    static uint8_t text[2 * HASH_BYTES + 5];
    struct source *s = &sources[0];
    struct clapet_sha256 sha;
    uint8_t want[32];
    int fd;

    for (size_t i = 0; i < sizeof text; i++)
        text[i] = (uint8_t)(i * 31 + (i >> 8) * 7 + (i >> 16));
    clapet_sha256_init(&sha);
    clapet_sha256_update(&sha, text, sizeof text);
    clapet_sha256_final(&sha, want);
    open_flows();
    s->flow = &flow;
    CHECK(mkdir("high/sent", 0700) == 0);
    fd = open("high/" NAME, O_WRONLY | O_CREAT, 0600);
    CHECK(fd >= 0 && write(fd, text, sizeof text) == (ssize_t)sizeof text && close(fd) == 0);
    CHECK(next_file(s, 0) == 1 && s->data && !memcmp(s->digest, want, sizeof want));
    close_file(s, 0);
    new_scan(s);
    close_flows();
}

/* After the work on a file its flow pauses for as long, once for each other flow
 * that has files, whether the file can be sent or not, so that the others get their turns. */
static void test_pause(void)
{
    static const struct clapet_flow flow = { .name = "high", .max_size = 100, .repeat = 1 };
    struct source *s = &sources[0];

    open_flows();
    s->flow = &flow;
    CHECK(mkdir("high/sent", 0700) == 0 && mkdir("high/rejected", 0700) == 0);
    clock_ns = 5000000000u;
    read_ns = 3000000000u;
    sources[1].found = 1;
    CHECK(write_file("high/" NAME, "some text") == 0);
    cut_at_read = "high/" NAME;
    find_file(s, 0); /* two reads: one byte, then the end */
    CHECK(!s->data && clock_ns == 11000000000u && s->rescan_ns == 17000000000u);
    CHECK(write_file("high/" NAME, "some text") == 0);
    new_scan(s);
    find_file(s, 0);
    CHECK(s->data && clock_ns == 14000000000u && s->rescan_ns == 17000000000u);
    close_file(s, 0);
    /* Nothing there. */
    new_scan(s);
    find_file(s, 0);
    CHECK(!s->data && s->rescan_ns == clock_ns + RESCAN_NS);
    /* Three flows, then one. */
    for (uint32_t others = 2;; others = 0) {
        sources[2] = sources[1];
        n_sources = others + 1;
        CHECK(write_file("high/" NAME, "some text") == 0);
        new_scan(s);
        find_file(s, 0);
        CHECK(s->data && s->rescan_ns == clock_ns + others * read_ns);
        close_file(s, 0);
        if (!others)
            break;
    }
    /* One of the two others has no files. */
    n_sources = 3;
    sources[2].found = 0;
    CHECK(write_file("high/" NAME, "some text") == 0);
    new_scan(s);
    find_file(s, 0);
    CHECK(s->found && s->rescan_ns == clock_ns + read_ns);
    close_file(s, 0);
    new_scan(s);
    find_file(s, 0);
    CHECK(!s->found);
    /* The flow that is due first, wherever it is. */
    n_sources = 3;
    for (uint32_t i = 0; i < 3; i++) {
        for (uint32_t k = 0; k < 3; k++)
            sources[k].rescan_ns = k == i ? 7 : 8 + k;
        CHECK(wake_ns() == 7);
    }
    n_sources = 2;
    new_scan(s);
    read_ns = 0;
    close_flows();
}

/* A pipe that takes the name of a file after the scan has looked at it. */
static void test_pipe(void)
{
    static const struct clapet_flow flow = { .name = "high", .max_size = 100, .repeat = 1 };
    struct source *s = &sources[0];
    int files = open_files();

    open_flows();
    s->flow = &flow;
    CHECK(mkdir("high/rejected", 0700) == 0 && mkfifo("high/" NAME, 0600) == 0);
    alarm(10); /* if it waits for a writer */
    open_file(s, NAME, 0);
    alarm(0);
    CHECK(!s->data && absent("high/" NAME) && !absent("high/rejected/" NAME));
    close_flows();
    CHECK(open_files() == files);
}

/* role_ingress does not return once it has started, so only refusals are tried. */
static void test_start(void)
{
    const struct clapet_flow *a = &clapet_policy.flows[0], *b = &clapet_policy.flows[1];
    char path[64], target[64], said[256] = "";
    int err = dup(2), to = open("stderr", O_RDWR | O_CREAT, 0600);
    int code;

    CHECK(clapet_policy.n_flows >= 2 && a->ingress == b->ingress);
    CHECK(mkdir("in", 0700) == 0);
    snprintf(path, sizeof path, "in/%s", b->name);
    snprintf(target, sizeof target, "%s/sent", a->name);
    CHECK(symlink(target, path) == 0);
    CHECK(err >= 0 && to >= 0 && dup2(to, 2) == 2);
    alarm(10); /* if it does start */
    code = role_ingress(a->ingress, "in", 0, 0);
    alarm(0);
    CHECK(dup2(err, 2) == 2 && pread(to, said, sizeof said - 1, 0) > 0);
    CHECK(code == 1 && strstr(said, "not started") && strstr(said, b->name));
    close(err);
    close(to);
}

int main(void)
{
    char dir[] = "/tmp/test_ingress.XXXXXX", cmd[64];

    if (!mkdtemp(dir) || chdir(dir) < 0) {
        perror("test_ingress");
        return 1;
    }
    test_move("sent");
    test_move("rejected");
    test_stuck();
    test_unreadable();
    test_cut_short();
    test_hash();
    test_pause();
    test_pipe();
    test_start();
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", dir);
    CHECK(chdir("/") == 0 && system(cmd) == 0);
    if (failures)
        return 1;
    printf("test_ingress: ok\n");
    return 0;
}
