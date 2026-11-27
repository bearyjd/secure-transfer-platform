/*
 * clapet: compiled flow policy.
 *
 * tools/policyc.py turns a policy TOML file into a C source file that
 * defines `clapet_policy`. The table is constant data linked into the image;
 * there is no way to change it at run time.
 *
 * Naming: "ingress" is the side data comes from, "egress" is the side it
 * goes to. Nothing ever moves from egress to ingress. These are directions,
 * not protection levels: a deployment's HIGH and LOW routes are two flows
 * to two different egress interfaces.
 */
#ifndef CLAPET_POLICY_H
#define CLAPET_POLICY_H

#include <stdint.h>

#define CLAPET_MAX_FLOWS 64u
#define CLAPET_MAX_IFACES 8u

struct clapet_flow {
    uint32_t id;
    const char *name;
    uint16_t ingress;   /* index into ingress_names */
    uint16_t egress;    /* index into egress_names */
    uint64_t max_size;  /* bytes per transfer */
    uint32_t rate;      /* cells per second */
    uint32_t burst;     /* cells */
    uint32_t repeat;    /* times each transfer is sent */
};

struct clapet_policy {
    uint32_t version;
    uint8_t sha256[32]; /* hash of the policy source file */
    uint32_t n_ingress;
    const char *const *ingress_names;
    uint32_t n_egress;
    const char *const *egress_names;
    uint32_t n_flows;
    const struct clapet_flow *flows;
};

extern const struct clapet_policy clapet_policy;

/* Returns the flow with this id, or a null pointer. */
const struct clapet_flow *clapet_policy_find(const struct clapet_policy *p, uint32_t id);

#endif
