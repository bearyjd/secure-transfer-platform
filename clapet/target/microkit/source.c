/*
 * Stand-in for an ingress interface on seL4: writes a few test transfers
 * to its ingress ring, including ones the guard must drop. On a real
 * target this protection domain is replaced by a network driver and proxy.
 */
#include <stdint.h>
#include <microkit.h>

#include "clapet/chunk.h"
#include "clapet/policy.h"
#include "clapet/ring.h"
#include "clapet/sha256.h"
#include "log.h"

#ifndef IFACE
#error "build with -DIFACE=<ingress index>"
#endif

uintptr_t ring_out;

static void send(struct clapet_ring *r, uint32_t flow_id, uint8_t tag, const char *text, int corrupt)
{
    static uint8_t payload[CLAPET_CELL_PAYLOAD];
    uint8_t id[16] = { 0 }, digest[32];
    struct clapet_sha256 sha;
    uint32_t n = 0;

    while (text[n])
        n++;
    id[15] = tag;
    clapet_sha256_init(&sha);
    clapet_sha256_update(&sha, text, n);
    clapet_sha256_final(&sha, digest);
    uint32_t len = clapet_chunk_build(payload, id, n, 0, digest, (const uint8_t *)text, n);
    if (corrupt)
        payload[0] = 'X';
    clapet_ring_put(r, CLAPET_KIND_DATA, flow_id, payload, len);
}

void init(void)
{
    struct clapet_ring *r = (struct clapet_ring *)ring_out;
    const struct clapet_policy *p = &clapet_policy;
    uint8_t tag = 1;

    for (uint32_t i = 0; i < p->n_flows; i++)
        if (p->flows[i].ingress == IFACE)
            send(r, p->flows[i].id, tag++, p->flows[i].name, 0);
    send(r, 9999, tag++, "no such flow", 0);
    for (uint32_t i = 0; i < p->n_flows; i++)
        if (p->flows[i].ingress == IFACE) {
            send(r, p->flows[i].id, tag++, "malformed frame", 1);
            break;
        }
    log_str("source: wrote test transfers");
    log_end();
}

void notified(microkit_channel ch)
{
    (void)ch;
}
