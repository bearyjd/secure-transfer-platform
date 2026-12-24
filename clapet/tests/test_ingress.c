/*
 * Where ingress puts a file that it has sent or refused. If sent/ or rejected/
 * led to the directory of another flow, that flow would send the file as its
 * own. The functions of ingress are called directly, so nothing here depends on
 * when a scan happens.
 */
#include "sim.h"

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

static char last_log[512];

static void test_log(struct clapet_ring *log, const char *fmt, ...)
{
    va_list ap;

    (void)log;
    va_start(ap, fmt);
    vsnprintf(last_log, sizeof last_log, fmt, ap);
    va_end(ap);
}

#define sim_log test_log
#include "../sim/ingress.c"

#define NAME "00000000-0000-4000-8000-000000000001.pkg"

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
    test_start();
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", dir);
    CHECK(chdir("/") == 0 && system(cmd) == 0);
    if (failures)
        return 1;
    printf("test_ingress: ok\n");
    return 0;
}
