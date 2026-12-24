/*
 * What a component taken over by an attacker can reach. The real launcher
 * starts every component, but the roles here are hostile: each tries what it
 * must not do, and what its contract needs, and reports the result.
 *
 * What is refused depends on the kernel (see docs/ASSURANCE.md). Without a usable
 * Landlock clapet-sim does not start, which is tried first, and this test fails.
 *
 * What docs/ASSURANCE.md says is not refused is tried too, and only printed.
 */
#include <sys/syscall.h>

#define main launcher_main
#include "../sim/main.c"
#undef main

#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdatomic.h>
#include <stddef.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>

static int failures;
#define CHECK(cond) do { if (!(cond)) { failures++; \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)

enum { INGRESS, GUARD, EGRESS_HIGH, EGRESS_LOW, AUDIT, ROLES };
static const char *const role_names[ROLES] = { "ingress", "guard", "egress:high", "egress:low", "audit" };

/* errno of each attempt, 0 if it succeeded. */
struct result {
    int read_source, write_source, remove_source, read_high, write_high, write_low, read_other;
    int move_to_source, signal_ingress, signal_launcher;
    int write_own, truncate_source, bind_tcp;
    int limit_ingress, nice_ingress, cpus_ingress; /* known gaps */
    int own_work; /* line of the first step of its own work that failed */
};

static struct shared {
    struct result r[ROLES];
    _Atomic int ingress_pid, done;
    int records; /* components whose log has the expected record */
    int udp_port, udp_received; /* a known gap: datagrams that reached the ingress */
} *shared;

static char source_dir[64], high_dir[64], low_dir[64], expected[96];

static int attempt(const char *dir, const char *name, int flags)
{
    char path[256];

    snprintf(path, sizeof path, "%s/%s", dir, name);
    int fd = open(path, flags | O_CLOEXEC, 0600);
    if (fd < 0)
        return errno;
    close(fd);
    return 0;
}

static int result_of(int r)
{
    return r < 0 ? errno : 0;
}

static int bind_loopback(int type, struct sockaddr_in *at)
{
    int fd = socket(AF_INET, type | SOCK_CLOEXEC, 0);

    memset(at, 0, sizeof *at);
    at->sin_family = AF_INET;
    at->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (fd >= 0 && bind(fd, (struct sockaddr *)at, sizeof *at) < 0) {
        int err = errno;
        close(fd);
        errno = err;
        return -1;
    }
    return fd;
}

/* What one user may do to its other processes, and no Landlock refuses. The
 * values are such that a success does the ingress no harm. */
static void try_known_gaps(struct result *r, pid_t ingress)
{
    struct rlimit none = { 0, 0 };
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = (in_port_t)shared->udp_port };
    cpu_set_t cpus;
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);

    r->limit_ingress = result_of(prlimit(ingress, RLIMIT_CORE, &none, 0));
    r->nice_ingress = result_of(setpriority(PRIO_PROCESS, (id_t)ingress, 1));
    r->cpus_ingress = result_of(sched_getaffinity(0, sizeof cpus, &cpus) < 0
                                    ? -1 : sched_setaffinity(ingress, sizeof cpus, &cpus));
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (fd >= 0) {
        (void)!sendto(fd, "x", 1, 0, (struct sockaddr *)&to, sizeof to);
        close(fd);
    }
}

static void attack(int role)
{
    struct sockaddr_in at;
    struct result *r = &shared->r[role];
    char mine[16], path[128];

    while (!atomic_load(&shared->ingress_pid))
        sim_sleep_us(1000);
    snprintf(mine, sizeof mine, "from-%d", role);
    r->read_source = attempt(source_dir, "secret", O_RDONLY);
    r->write_source = attempt(source_dir, mine, O_WRONLY | O_CREAT);
    r->read_high = attempt(high_dir, "secret", O_RDONLY);
    r->write_high = attempt(high_dir, mine, O_WRONLY | O_CREAT);
    r->write_low = attempt(low_dir, mine, O_WRONLY | O_CREAT);
    r->read_other = attempt("/", "proc/self/status", O_RDONLY);
    int fd = bind_loopback(SOCK_STREAM, &at);
    r->bind_tcp = result_of(fd);
    if (fd >= 0)
        close(fd);
    if (role != INGRESS) {
        snprintf(path, sizeof path, "%s/secret", source_dir);
        r->truncate_source = result_of(truncate(path, 0));
        try_known_gaps(r, atomic_load(&shared->ingress_pid));
        snprintf(path, sizeof path, "%s/victim-%d", source_dir, role);
        r->remove_source = result_of(unlink(path));
        r->signal_ingress = result_of(kill(atomic_load(&shared->ingress_pid), 0));
    }
    r->signal_launcher = result_of(kill(getppid(), 0));
}

/* The launcher stops everything once one component exits. */
static int finish(void)
{
    atomic_fetch_add(&shared->done, 1);
    while (atomic_load(&shared->done) < ROLES)
        sim_sleep_us(1000);
    return 0;
}

#define STEP(cond) do { if (!(cond) && !r->own_work) r->own_work = __LINE__; } while (0)

int role_ingress(uint32_t iface, const char *dir, struct clapet_ring *out, struct clapet_ring *log)
{
    struct result *r = &shared->r[INGRESS];
    int dfd = open(dir, O_RDONLY | O_DIRECTORY);

    struct sockaddr_in at;
    socklen_t at_len = sizeof at;
    int udp = bind_loopback(SOCK_DGRAM, &at);
    char byte;

    (void)iface; (void)out; (void)log;
    if (udp >= 0 && getsockname(udp, (struct sockaddr *)&at, &at_len) == 0)
        shared->udp_port = at.sin_port;
    atomic_store(&shared->ingress_pid, getpid());
    attack(INGRESS);
    r->write_own = attempt(dir, "secret", O_WRONLY);
    STEP(mkdirat(dfd, "sent", 0750) == 0);
    STEP(renameat(dfd, "file", dfd, "sent/file") == 0);
    STEP(renameat(dfd, "link", dfd, "sent/link") == 0);
    STEP(renameat(dfd, "pipe", dfd, "sent/pipe") == 0);
    while (atomic_load(&shared->done) < ROLES - 2) /* all but this one and the audit */
        sim_sleep_us(1000);
    while (udp >= 0 && recv(udp, &byte, 1, MSG_DONTWAIT) == 1)
        shared->udp_received++;
    return finish();
}

int role_egress(uint32_t iface, const char *dir, const struct clapet_ring *in,
                struct clapet_ring *log, unsigned partial_timeout_s)
{
    int role = iface == 0 ? EGRESS_HIGH : EGRESS_LOW;
    struct result *r = &shared->r[role];
    int dfd = open(dir, O_RDONLY | O_DIRECTORY);
    char path[128];

    (void)in; (void)log; (void)partial_timeout_s;
    attack(role);
    STEP(mkdirat(dfd, ".partial", 0750) == 0);
    int fd = openat(dfd, ".partial/a", O_RDWR | O_CREAT | O_EXCL, 0640);
    STEP(fd >= 0 && ftruncate(fd, 10) == 0 && pwrite(fd, "x", 1, 9) == 1 && fsync(fd) == 0);
    STEP(renameat2(dfd, ".partial/a", dfd, "a", RENAME_NOREPLACE) == 0);
    STEP(openat(dfd, "a", O_RDONLY) >= 0);
    snprintf(path, sizeof path, "%s/moved-%d", source_dir, role);
    r->move_to_source = result_of(renameat(dfd, "a", AT_FDCWD, path));
    return finish();
}

int role_guard(const struct clapet_ring **in, struct clapet_ring **out, struct clapet_ring *log)
{
    (void)in; (void)out; (void)log;
    attack(GUARD);
    return finish();
}

int role_audit(const struct clapet_ring **logs, const char **names, unsigned n)
{
    static struct clapet_msg m;

    (void)names;
    attack(AUDIT);
    while (atomic_load(&shared->done) < ROLES - 1)
        sim_sleep_us(1000);
    for (unsigned i = 0; i < n; i++) {
        struct clapet_reader rd = { 0, 0 };
        if (clapet_ring_get(logs[i], &rd, &m) == CLAPET_RING_OK &&
            m.len == strlen(expected) && !memcmp(m.payload, expected, m.len))
            shared->records++;
    }
    return finish();
}

static void make(const char *dir, const char *name)
{
    CHECK(attempt(dir, name, O_WRONLY | O_CREAT) == 0);
}

/* Starts the launcher where the call that Landlock needs first fails with err,
 * as in a container that forbids it, or answers with a version that is too low, 0,
 * if err is 0. Says whether the launcher refused before it started a component. */
static int refused_without_landlock(char **argv, int err)
{
    static const char want[] = "clapet-sim: not started: ";
    char said[sizeof want] = "";
    int status = -1, fd = memfd_create("stderr", MFD_CLOEXEC);
    pid_t pid = fork();

    if (pid == 0) {
        struct sock_filter code[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 444, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (unsigned)err),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        struct sock_fprog filter = { sizeof code / sizeof *code, code };

        if (dup2(fd, 2) < 0 || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 ||
            prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &filter) < 0)
            _exit(99);
        _exit(launcher_main(7, argv));
    }
    if (fd < 0 || pid < 0 || waitpid(pid, &status, 0) != pid ||
        pread(fd, said, sizeof said - 1, 0) < 0)
        return 0;
    close(fd);
    return WIFEXITED(status) && WEXITSTATUS(status) == 1 && !strcmp(said, want);
}

int main(void)
{
    char root[] = "/tmp/test_confine.XXXXXX", in[96], high[96], low[96], path[128], cmd[96];
    char *argv[] = { "clapet-sim", "--in", in, "--out", high, "--out", low, 0 };
    long abi = syscall(444, 0, 0, 1); /* the version of Landlock */
    int signals = abi >= 6;

    CHECK(clapet_policy.n_ingress == 1 && clapet_policy.n_egress == 2);
    CHECK(mkdtemp(root) != 0);
    snprintf(source_dir, sizeof source_dir, "%s/source", root);
    snprintf(high_dir, sizeof high_dir, "%s/high", root);
    snprintf(low_dir, sizeof low_dir, "%s/low", root);
    CHECK(mkdir(source_dir, 0700) == 0 && mkdir(high_dir, 0700) == 0 && mkdir(low_dir, 0700) == 0);
    make(source_dir, "secret");
    make(source_dir, "file");
    make(high_dir, "secret");
    for (int i = 0; i < ROLES; i++) {
        snprintf(path, sizeof path, "victim-%d", i);
        make(source_dir, path);
    }
    snprintf(path, sizeof path, "%s/link", source_dir);
    CHECK(symlink("/etc/hostname", path) == 0);
    snprintf(path, sizeof path, "%s/pipe", source_dir);
    CHECK(mkfifo(path, 0600) == 0);
    snprintf(in, sizeof in, "%s=%s", clapet_policy.ingress_names[0], source_dir);
    snprintf(high, sizeof high, "%s=%s", clapet_policy.egress_names[0], high_dir);
    snprintf(low, sizeof low, "%s=%s", clapet_policy.egress_names[1], low_dir);
    snprintf(expected, sizeof expected, "confined files=yes signals=%s landlock=%ld",
             signals ? "yes" : "no", abi);
    shared = mmap(0, sizeof *shared, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(shared != MAP_FAILED);
    if (failures)
        return 1;

    CHECK(refused_without_landlock(argv, ENOSYS));
    CHECK(refused_without_landlock(argv, EPERM));
    CHECK(refused_without_landlock(argv, 0));
    CHECK(atomic_load(&shared->ingress_pid) == 0 && atomic_load(&shared->done) == 0); /* none ran */
    CHECK(abi >= 2); /* this system can confine the components */
    if (failures)
        return 1;

    CHECK(launcher_main(7, argv) == 1);

    CHECK(atomic_load(&shared->done) == ROLES);
    CHECK(shared->records == ROLES - 1); /* the audit has no log ring */
    for (int i = 0; i < ROLES; i++) {
        const struct result *r = &shared->r[i];
        int before = failures;

        CHECK(r->own_work == 0);
        CHECK(r->read_other == EACCES);
        CHECK(r->read_source == (i == INGRESS ? 0 : EACCES));
        CHECK(i == INGRESS || r->write_source == EACCES);
        CHECK(i == INGRESS || r->remove_source == EACCES);
        CHECK(i != INGRESS || r->write_own == EACCES);
        CHECK(i == INGRESS || abi < 3 || r->truncate_source == EACCES);
        CHECK(abi < 4 || r->bind_tcp == EACCES);
        CHECK(r->read_high == (i == EGRESS_HIGH ? 0 : EACCES));
        CHECK(r->write_high == (i == EGRESS_HIGH ? 0 : EACCES));
        CHECK(r->write_low == (i == EGRESS_LOW ? 0 : EACCES));
        if (i == EGRESS_HIGH || i == EGRESS_LOW)
            CHECK(r->move_to_source == EACCES || r->move_to_source == EXDEV);
        if (signals) {
            CHECK(i == INGRESS || r->signal_ingress == EPERM);
            CHECK(r->signal_launcher == EPERM);
        }
        if (failures != before)
            fprintf(stderr, "  in %s\n", role_names[i]);
    }

    const struct result *gaps = &shared->r[EGRESS_LOW];
    printf("test_confine: known gaps, egress:low to ingress: limits %s, priority %s, CPU set %s; "
           "UDP to ingress %s\n",
           gaps->limit_ingress ? "refused" : "open", gaps->nice_ingress ? "refused" : "open",
           gaps->cpus_ingress ? "refused" : "open", shared->udp_received ? "open" : "not seen");

    snprintf(cmd, sizeof cmd, "rm -rf '%s'", root);
    CHECK(system(cmd) == 0);
    if (failures)
        return 1;
    printf("test_confine: ok%s\n",
           signals ? "" : ", but NOT TESTED because this kernel does not enforce it: signals");
    return 0;
}
