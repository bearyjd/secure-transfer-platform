/*
 * clapet: policy guard.
 *
 * The guard is the only component that touches both sides. It takes a
 * private copy of a cell from an ingress ring and decides whether it may be
 * written to an egress ring, and which one. It keeps no state that depends
 * on anything downstream. Freestanding C11.
 */
#ifndef CLAPET_GUARD_H
#define CLAPET_GUARD_H

#include "clapet/chunk.h"
#include "clapet/policy.h"
#include "clapet/ring.h"

enum clapet_verdict {
    CLAPET_PASS = 0,
    CLAPET_DROP_KIND,    /* not a data cell */
    CLAPET_DROP_NO_FLOW, /* flow id not in the policy */
    CLAPET_DROP_INGRESS, /* flow is not allowed on this ingress interface */
    CLAPET_DROP_FRAME,   /* payload is not a well-formed chunk */
    CLAPET_DROP_SIZE,    /* transfer larger than the flow's max_size */
    CLAPET_DROP_RATE,    /* over the flow's rate limit */
    CLAPET_VERDICT_COUNT
};

struct clapet_flow_state {
    uint64_t millitokens;
    uint64_t last_ms;
    uint64_t counts[CLAPET_VERDICT_COUNT];
};

struct clapet_guard {
    const struct clapet_policy *policy;
    struct clapet_flow_state flows[CLAPET_MAX_FLOWS];
    uint64_t unknown[CLAPET_VERDICT_COUNT]; /* drops not tied to a flow */
};

void clapet_guard_init(struct clapet_guard *g, const struct clapet_policy *policy,
                       uint64_t now_ms);

/*
 * ingress is the index of the ring the cell arrived on. It is supplied by
 * the caller from the ring's identity, never taken from the cell.
 * On CLAPET_PASS, *flow_out is the matched flow; its egress field names the
 * only ring the cell may be written to.
 */
enum clapet_verdict clapet_guard_check(struct clapet_guard *g, uint32_t ingress,
                                       const struct clapet_msg *msg, uint64_t now_ms,
                                       const struct clapet_flow **flow_out);

const char *clapet_verdict_name(enum clapet_verdict v);

#endif
