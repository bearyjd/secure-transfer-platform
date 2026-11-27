#include "clapet/guard.h"

const struct clapet_flow *clapet_policy_find(const struct clapet_policy *p, uint32_t id)
{
    for (uint32_t i = 0; i < p->n_flows; i++)
        if (p->flows[i].id == id)
            return &p->flows[i];
    return 0;
}

static int find_index(const struct clapet_policy *p, uint32_t id)
{
    for (uint32_t i = 0; i < p->n_flows && i < CLAPET_MAX_FLOWS; i++)
        if (p->flows[i].id == id)
            return (int)i;
    return -1;
}

void clapet_guard_init(struct clapet_guard *g, const struct clapet_policy *policy,
                       uint64_t now_ms)
{
    __builtin_memset(g, 0, sizeof *g);
    g->policy = policy;
    for (uint32_t i = 0; i < policy->n_flows && i < CLAPET_MAX_FLOWS; i++) {
        g->flows[i].millitokens = (uint64_t)policy->flows[i].burst * 1000u;
        g->flows[i].last_ms = now_ms;
    }
}

static int take_token(struct clapet_flow_state *s, const struct clapet_flow *f, uint64_t now_ms)
{
    uint64_t cap = (uint64_t)f->burst * 1000u;
    if (now_ms > s->last_ms) {
        uint64_t elapsed = now_ms - s->last_ms;
        if (elapsed > 1000u * 60u)
            elapsed = 1000u * 60u; /* bound the multiplication */
        s->millitokens += elapsed * f->rate;
        if (s->millitokens > cap)
            s->millitokens = cap;
        s->last_ms = now_ms;
    }
    if (s->millitokens < 1000u)
        return 0;
    s->millitokens -= 1000u;
    return 1;
}

enum clapet_verdict clapet_guard_check(struct clapet_guard *g, uint32_t ingress,
                                       const struct clapet_msg *msg, uint64_t now_ms,
                                       const struct clapet_flow **flow_out)
{
    enum clapet_verdict v;
    struct clapet_chunk_hdr h;

    *flow_out = 0;

    if (msg->kind != CLAPET_KIND_DATA) {
        g->unknown[CLAPET_DROP_KIND]++;
        return CLAPET_DROP_KIND;
    }

    int i = find_index(g->policy, msg->flow_id);
    if (i < 0) {
        g->unknown[CLAPET_DROP_NO_FLOW]++;
        return CLAPET_DROP_NO_FLOW;
    }

    const struct clapet_flow *f = &g->policy->flows[i];
    struct clapet_flow_state *s = &g->flows[i];

    if (f->ingress != ingress) {
        v = CLAPET_DROP_INGRESS;
    } else if (!clapet_chunk_valid(msg->payload, msg->len)) {
        v = CLAPET_DROP_FRAME;
    } else {
        __builtin_memcpy(&h, msg->payload, sizeof h);
        if (h.total_len > f->max_size)
            v = CLAPET_DROP_SIZE;
        else if (!take_token(s, f, now_ms))
            v = CLAPET_DROP_RATE;
        else
            v = CLAPET_PASS;
    }

    s->counts[v]++;
    if (v == CLAPET_PASS)
        *flow_out = f;
    return v;
}

const char *clapet_verdict_name(enum clapet_verdict v)
{
    switch (v) {
    case CLAPET_PASS: return "pass";
    case CLAPET_DROP_KIND: return "drop_kind";
    case CLAPET_DROP_NO_FLOW: return "drop_no_flow";
    case CLAPET_DROP_INGRESS: return "drop_ingress";
    case CLAPET_DROP_FRAME: return "drop_frame";
    case CLAPET_DROP_SIZE: return "drop_size";
    case CLAPET_DROP_RATE: return "drop_rate";
    default: return "invalid";
    }
}
