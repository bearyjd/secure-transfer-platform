/*
 * Stand-in for an egress interface on seL4: reports each transfer that
 * reaches its egress ring. Built with -DCLAPET_PROBE it then tries to write
 * to that ring, which the kernel must refuse.
 */
#include <stdint.h>
#include <microkit.h>

#include "clapet/chunk.h"
#include "clapet/policy.h"
#include "clapet/ring.h"
#include "log.h"

#ifndef IFACE
#error "build with -DIFACE=<egress index>"
#endif

uintptr_t ring_in;

void init(void)
{
    const struct clapet_ring *r = (const struct clapet_ring *)ring_in;
    const char *name = clapet_policy.egress_names[IFACE];
    static struct clapet_msg msg;
    struct clapet_reader rd = { 0, 0 };

    for (;;) {
        if (clapet_ring_get(r, &rd, &msg) != CLAPET_RING_OK)
            continue;
        if (!clapet_chunk_valid(msg.payload, msg.len))
            continue;
        log_str("sink ");
        log_str(name);
        log_str(": received flow ");
        log_u64(msg.flow_id);
        log_str(" \"");
        log_bytes(msg.payload + CLAPET_CHUNK_HEADER, msg.len - CLAPET_CHUNK_HEADER);
        log_str("\"");
        log_end();
#ifdef CLAPET_PROBE
        log_str("sink ");
        log_str(name);
        log_str(": PROBE writing to the read-only ring");
        log_end();
        /* Give the audit domain time to print that line before the fault. */
        for (volatile uint64_t i = 0; i < 40000000ull * (IFACE + 1); i++)
            ;
        ((struct clapet_ring *)r)->cells[0].payload[0] = 0x55;
        log_str("PROBE FAILED: the write was allowed");
        log_end();
#endif
    }
}

void notified(microkit_channel ch)
{
    (void)ch;
}
