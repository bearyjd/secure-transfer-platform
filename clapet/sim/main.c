/*
 * clapet-sim: start every component as its own process and wire the rings.
 *
 *   clapet-sim --in source=/spool/source --out high=/spool/high --out low=/spool/low
 */
#include "sim.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAX_PROCS (2 * CLAPET_MAX_IFACES + 2)

static struct sim_ring in_ring[CLAPET_MAX_IFACES], out_ring[CLAPET_MAX_IFACES],
    log_ring[MAX_PROCS];
static unsigned n_logs;
static pid_t pids[MAX_PROCS];
static unsigned n_pids;
static volatile sig_atomic_t stopping;

static void on_signal(int sig)
{
    (void)sig;
    stopping = 1;
}

static void close_all_rings(void)
{
    const struct clapet_policy *p = &clapet_policy;
    for (uint32_t i = 0; i < p->n_ingress; i++) { close(in_ring[i].rw_fd); close(in_ring[i].ro_fd); }
    for (uint32_t i = 0; i < p->n_egress; i++) { close(out_ring[i].rw_fd); close(out_ring[i].ro_fd); }
    for (unsigned i = 0; i < n_logs; i++) { close(log_ring[i].rw_fd); close(log_ring[i].ro_fd); }
}

static void die(const char *what)
{
    fprintf(stderr, "clapet-sim: %s: %s\n", what, strerror(errno));
    exit(1);
}

/* Called in each child once it has made exactly the mappings its role
 * needs. After this the process holds no descriptor for any ring, so it
 * cannot make a new mapping, writable or otherwise. It also gives up every
 * file outside dir, or does not run; see docs/ASSURANCE.md. */
static void confine(const char *dir, enum sim_files may, char record[96])
{
    close_all_rings();
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    if (dir && sim_mkdir_p(dir) < 0) die(dir);
    int abi = sim_confine_files(dir, may);
    if (abi < 0) die("landlock");
    snprintf(record, 96, "confined files=yes signals=%s landlock=%d",
             abi >= 6 ? "yes" : "no", abi);
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0); /* same-user processes cannot ptrace or read our memory */
    signal(SIGINT, SIG_DFL);
    signal(SIGTERM, SIG_DFL);
}

static const char *lookup(char **kv, unsigned n, const char *name)
{
    size_t len = strlen(name);
    for (unsigned i = 0; i < n; i++)
        if (!strncmp(kv[i], name, len) && kv[i][len] == '=')
            return kv[i] + len + 1;
    return 0;
}

static void usage(void)
{
    const struct clapet_policy *p = &clapet_policy;
    char hex[65];

    sim_hex(p->sha256, 32, hex);
    fprintf(stderr, "usage: clapet-sim");
    for (uint32_t i = 0; i < p->n_ingress; i++)
        fprintf(stderr, " --in %s=DIR", p->ingress_names[i]);
    for (uint32_t i = 0; i < p->n_egress; i++)
        fprintf(stderr, " --out %s=DIR", p->egress_names[i]);
    fprintf(stderr, " [--partial-timeout SECONDS]\n       clapet-sim --policy\n");
    fprintf(stderr, "compiled policy: version %u, sha256 %s\n", p->version, hex);
}

int main(int argc, char **argv)
{
    const struct clapet_policy *p = &clapet_policy;
    char *ins[CLAPET_MAX_IFACES], *outs[CLAPET_MAX_IFACES];
    unsigned n_in = 0, n_out = 0, timeout_s = 30;
    static char names[MAX_PROCS][64];
    const char *name_ptrs[MAX_PROCS];
    char record[96];

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--policy")) {
            char hex[65];
            sim_hex(p->sha256, 32, hex);
            printf("version=%u sha256=%s\n", p->version, hex);
            for (uint32_t k = 0; k < p->n_flows; k++)
                printf("flow id=%u name=%s ingress=%s egress=%s max_size=%llu rate=%u repeat=%u\n",
                       p->flows[k].id, p->flows[k].name,
                       p->ingress_names[p->flows[k].ingress],
                       p->egress_names[p->flows[k].egress],
                       (unsigned long long)p->flows[k].max_size, p->flows[k].rate,
                       p->flows[k].repeat);
            return 0;
        } else if (!strcmp(argv[i], "--in") && i + 1 < argc && n_in < CLAPET_MAX_IFACES) {
            ins[n_in++] = argv[++i];
        } else if (!strcmp(argv[i], "--out") && i + 1 < argc && n_out < CLAPET_MAX_IFACES) {
            outs[n_out++] = argv[++i];
        } else if (!strcmp(argv[i], "--partial-timeout") && i + 1 < argc) {
            timeout_s = (unsigned)atoi(argv[++i]);
            if (timeout_s == 0)
                timeout_s = 1;
        } else {
            usage();
            return 2;
        }
    }
    for (uint32_t i = 0; i < p->n_ingress; i++)
        if (!lookup(ins, n_in, p->ingress_names[i])) { usage(); return 2; }
    for (uint32_t i = 0; i < p->n_egress; i++)
        if (!lookup(outs, n_out, p->egress_names[i])) { usage(); return 2; }
    if (n_in != p->n_ingress || n_out != p->n_egress) { usage(); return 2; }

    if (sim_landlock() < 0) {
        fprintf(stderr, "clapet-sim: not started: the components cannot be confined to their "
                        "directories without Landlock version 2 or later: %s\n", strerror(errno));
        return 1;
    }

    for (uint32_t i = 0; i < p->n_ingress; i++)
        if (sim_ring_create(&in_ring[i], "clapet-in") < 0) die("ring");
    for (uint32_t i = 0; i < p->n_egress; i++)
        if (sim_ring_create(&out_ring[i], "clapet-out") < 0) die("ring");
    n_logs = p->n_ingress + 1 + p->n_egress;
    for (unsigned i = 0; i < n_logs; i++)
        if (sim_ring_create(&log_ring[i], "clapet-log") < 0) die("ring");

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, 0);
    sigaction(SIGTERM, &sa, 0);

    unsigned slot = 0;

    /* Ingress processes: write one ingress ring and their own log ring. */
    for (uint32_t i = 0; i < p->n_ingress; i++, slot++) {
        snprintf(names[slot], sizeof names[slot], "ingress:%s", p->ingress_names[i]);
        pid_t pid = fork();
        if (pid < 0) die("fork");
        if (pid == 0) {
            prctl(PR_SET_PDEATHSIG, SIGKILL);
            struct clapet_ring *o = sim_map_rw(in_ring[i].rw_fd);
            struct clapet_ring *l = sim_map_rw(log_ring[slot].rw_fd);
            if (!o || !l) die("map");
            const char *dir = lookup(ins, n_in, p->ingress_names[i]);
            confine(dir, SIM_FILES_MOVE, record);
            sim_log(l, "%s", record);
            _exit(role_ingress(i, dir, o, l));
        }
        pids[n_pids++] = pid;
    }

    /* Guard: reads ingress rings, writes egress rings and its log ring. */
    snprintf(names[slot], sizeof names[slot], "guard");
    {
        pid_t pid = fork();
        if (pid < 0) die("fork");
        if (pid == 0) {
            const struct clapet_ring *gi[CLAPET_MAX_IFACES];
            struct clapet_ring *go[CLAPET_MAX_IFACES];
            prctl(PR_SET_PDEATHSIG, SIGKILL);
            for (uint32_t i = 0; i < p->n_ingress; i++)
                if (!(gi[i] = sim_map_ro(in_ring[i].ro_fd))) die("map");
            for (uint32_t i = 0; i < p->n_egress; i++)
                if (!(go[i] = sim_map_rw(out_ring[i].rw_fd))) die("map");
            struct clapet_ring *l = sim_map_rw(log_ring[slot].rw_fd);
            if (!l) die("map");
            confine(0, SIM_FILES_NONE, record);
            sim_log(l, "%s", record);
            _exit(role_guard(gi, go, l));
        }
        pids[n_pids++] = pid;
        slot++;
    }

    /* Egress processes: read one egress ring, write their own log ring. */
    for (uint32_t i = 0; i < p->n_egress; i++, slot++) {
        snprintf(names[slot], sizeof names[slot], "egress:%s", p->egress_names[i]);
        pid_t pid = fork();
        if (pid < 0) die("fork");
        if (pid == 0) {
            prctl(PR_SET_PDEATHSIG, SIGKILL);
            const struct clapet_ring *in = sim_map_ro(out_ring[i].ro_fd);
            struct clapet_ring *l = sim_map_rw(log_ring[slot].rw_fd);
            if (!in || !l) die("map");
            const char *dir = lookup(outs, n_out, p->egress_names[i]);
            confine(dir, SIM_FILES_WRITE, record);
            sim_log(l, "%s", record);
            _exit(role_egress(i, dir, in, l, timeout_s));
        }
        pids[n_pids++] = pid;
    }

    /* Audit: reads every log ring, writes nothing but stdout. */
    {
        pid_t pid = fork();
        if (pid < 0) die("fork");
        if (pid == 0) {
            const struct clapet_ring *logs[MAX_PROCS];
            prctl(PR_SET_PDEATHSIG, SIGKILL);
            for (unsigned i = 0; i < n_logs; i++) {
                if (!(logs[i] = sim_map_ro(log_ring[i].ro_fd))) die("map");
                name_ptrs[i] = names[i];
            }
            confine(0, SIM_FILES_NONE, record);
            fprintf(stderr, "clapet-sim: audit %s\n", record); /* it has no log ring */
            _exit(role_audit(logs, name_ptrs, n_logs));
        }
        pids[n_pids++] = pid;
    }

    /* The parent keeps no ring access at all. */
    close_all_rings();

    int status = 0;
    while (!stopping) {
        pid_t gone = waitpid(-1, &status, 0);
        if (gone > 0) {
            fprintf(stderr, "clapet-sim: a component exited; stopping all\n");
            break;
        }
        if (gone < 0 && errno != EINTR)
            break;
    }
    for (unsigned i = 0; i < n_pids; i++)
        kill(pids[i], SIGKILL); /* one that is still starting could miss SIGTERM */
    while (waitpid(-1, 0, 0) > 0)
        ;
    return stopping ? 0 : 1;
}
