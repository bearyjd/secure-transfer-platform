/*
 * Audit domain: reads every other domain's log ring through a read-only
 * mapping and prints each record as one line. It is the only domain that
 * prints, so lines never interleave, and it can write to no ring at all.
 */
#include <stdint.h>
#include <microkit.h>

#include "clapet/ring.h"

/* Patched by the Microkit tool; unused entries stay zero. */
uintptr_t log_in_0, log_in_1, log_in_2, log_in_3, log_in_4, log_in_5, log_in_6, log_in_7,
    log_in_8, log_in_9, log_in_10, log_in_11, log_in_12, log_in_13, log_in_14, log_in_15;

void init(void)
{
    const uintptr_t addr[] = { log_in_0, log_in_1, log_in_2, log_in_3, log_in_4, log_in_5,
                               log_in_6, log_in_7, log_in_8, log_in_9, log_in_10, log_in_11,
                               log_in_12, log_in_13, log_in_14, log_in_15 };
    static struct clapet_reader rd[16];
    static struct clapet_msg msg;

    for (;;) {
        for (int i = 0; i < 16; i++) {
            if (!addr[i])
                continue;
            while (clapet_ring_get((const struct clapet_ring *)addr[i], &rd[i], &msg) == CLAPET_RING_OK) {
                if (msg.kind != CLAPET_KIND_LOG)
                    continue;
                for (uint32_t k = 0; k < msg.len; k++)
                    microkit_dbg_putc(msg.payload[k] >= 0x20 && msg.payload[k] <= 0x7e
                                          ? (char)msg.payload[k] : '?');
                microkit_dbg_putc('\n');
            }
        }
    }
}

void notified(microkit_channel ch)
{
    (void)ch;
}
