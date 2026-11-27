/*
 * The policy guard as an seL4 protection domain. Same core code as the
 * Linux build. It has read-only mappings of the ingress rings, read-write
 * mappings of the egress rings, and no channel to anything.
 */
#include <stdint.h>
#include <microkit.h>

#include "clapet/guard.h"
#include "log.h"

/* Patched by the Microkit tool from the generated system description. */
uintptr_t ingress_ring_0, ingress_ring_1, ingress_ring_2, ingress_ring_3,
    ingress_ring_4, ingress_ring_5, ingress_ring_6, ingress_ring_7;
uintptr_t egress_ring_0, egress_ring_1, egress_ring_2, egress_ring_3,
    egress_ring_4, egress_ring_5, egress_ring_6, egress_ring_7;

void init(void)
{
    const struct clapet_policy *p = &clapet_policy;
    const uintptr_t in_addr[] = { ingress_ring_0, ingress_ring_1, ingress_ring_2, ingress_ring_3,
                                  ingress_ring_4, ingress_ring_5, ingress_ring_6, ingress_ring_7 };
    const uintptr_t out_addr[] = { egress_ring_0, egress_ring_1, egress_ring_2, egress_ring_3,
                                   egress_ring_4, egress_ring_5, egress_ring_6, egress_ring_7 };
    static struct clapet_guard g;
    static struct clapet_msg msg;
    static struct clapet_reader rd[CLAPET_MAX_IFACES];
    /*
     * Placeholder clock: this demo has no timer, so time advances one
     * millisecond per polling pass. The rate limit is therefore not
     * meaningful here. A real target gives the guard its own timer.
     */
    uint64_t now_ms = 0;

    clapet_guard_init(&g, p, now_ms);
    log_str("guard: ready");
    log_end();

    for (;;) {
        now_ms++;
        for (uint32_t i = 0; i < p->n_ingress; i++) {
            const struct clapet_ring *in = (const struct clapet_ring *)in_addr[i];
            const struct clapet_flow *f;

            while (clapet_ring_get(in, &rd[i], &msg) == CLAPET_RING_OK) {
                enum clapet_verdict v = clapet_guard_check(&g, i, &msg, now_ms, &f);
                log_str("guard: flow ");
                log_u64(msg.flow_id);
                log_str(" ");
                log_str(clapet_verdict_name(v));
                if (v == CLAPET_PASS) {
                    log_str(" -> ");
                    log_str(p->egress_names[f->egress]);
                    clapet_ring_put((struct clapet_ring *)out_addr[f->egress],
                                    CLAPET_KIND_DATA, f->id, msg.payload, msg.len);
                }
                log_end();
            }
        }
    }
}

void notified(microkit_channel ch)
{
    (void)ch;
}
