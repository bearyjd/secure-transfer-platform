/*
 * Guard process: the only component with a mapping on both sides. It reads
 * ingress rings (read-only) and writes egress rings. It has no file system
 * or network use after start-up.
 */
#include "sim.h"

#include <stdio.h>
#include <string.h>

int role_guard(const struct clapet_ring **in, struct clapet_ring **out,
               struct clapet_ring *log)
{
    const struct clapet_policy *p = &clapet_policy;
    static struct clapet_guard g;
    static struct clapet_msg msg;
    struct clapet_reader rd[CLAPET_MAX_IFACES];
    uint64_t reported[CLAPET_MAX_FLOWS][CLAPET_VERDICT_COUNT];
    uint64_t reported_unknown[CLAPET_VERDICT_COUNT], reported_lost[CLAPET_MAX_IFACES];
    uint64_t last_report = sim_now_ms();

    memset(rd, 0, sizeof rd);
    memset(reported, 0, sizeof reported);
    memset(reported_unknown, 0, sizeof reported_unknown);
    memset(reported_lost, 0, sizeof reported_lost);
    clapet_guard_init(&g, p, sim_now_ms());
    sim_log(log, "ready policy_version=%u", p->version);

    for (;;) {
        int progress = 0;
        uint64_t now = sim_now_ms();

        for (uint32_t i = 0; i < p->n_ingress; i++) {
            for (int burst = 0; burst < 64; burst++) {
                enum clapet_ring_result r = clapet_ring_get(in[i], &rd[i], &msg);
                const struct clapet_flow *f;

                if (r == CLAPET_RING_EMPTY)
                    break;
                progress = 1;
                if (r != CLAPET_RING_OK)
                    continue;
                if (clapet_guard_check(&g, i, &msg, now, &f) == CLAPET_PASS)
                    clapet_ring_put(out[f->egress], CLAPET_KIND_DATA, f->id,
                                    msg.payload, msg.len);
            }
        }

        if (now - last_report >= 1000) {
            last_report = now;
            for (uint32_t i = 0; i < p->n_flows; i++) {
                if (!memcmp(reported[i], g.flows[i].counts, sizeof reported[i]))
                    continue;
                memcpy(reported[i], g.flows[i].counts, sizeof reported[i]);
                const uint64_t *c = g.flows[i].counts;
                sim_log(log, "flow=%s pass=%llu drop_ingress=%llu drop_frame=%llu "
                        "drop_size=%llu drop_rate=%llu", p->flows[i].name,
                        (unsigned long long)c[CLAPET_PASS],
                        (unsigned long long)c[CLAPET_DROP_INGRESS],
                        (unsigned long long)c[CLAPET_DROP_FRAME],
                        (unsigned long long)c[CLAPET_DROP_SIZE],
                        (unsigned long long)c[CLAPET_DROP_RATE]);
            }
            if (memcmp(reported_unknown, g.unknown, sizeof reported_unknown)) {
                memcpy(reported_unknown, g.unknown, sizeof reported_unknown);
                sim_log(log, "unmatched drop_kind=%llu drop_no_flow=%llu",
                        (unsigned long long)g.unknown[CLAPET_DROP_KIND],
                        (unsigned long long)g.unknown[CLAPET_DROP_NO_FLOW]);
            }
            for (uint32_t i = 0; i < p->n_ingress; i++) {
                if (rd[i].lost != reported_lost[i]) {
                    reported_lost[i] = rd[i].lost;
                    sim_log(log, "ring=%s lost=%llu", p->ingress_names[i],
                            (unsigned long long)rd[i].lost);
                }
            }
        }
        if (!progress)
            sim_sleep_us(200);
    }
}
