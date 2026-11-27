/* Audit: reads every component's log ring (read-only) and prints one line
 * per record. It can write to nothing but its own standard output. */
#include "sim.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

int role_audit(const struct clapet_ring **logs, const char **names, unsigned n)
{
    static struct clapet_msg msg;
    struct clapet_reader rd[2 * CLAPET_MAX_IFACES + 1];

    memset(rd, 0, sizeof rd);
    setvbuf(stdout, 0, _IOLBF, 0);
    for (;;) {
        int progress = 0;
        for (unsigned i = 0; i < n; i++) {
            enum clapet_ring_result r;
            while ((r = clapet_ring_get(logs[i], &rd[i], &msg)) != CLAPET_RING_EMPTY) {
                progress = 1;
                struct timespec ts;
                clock_gettime(CLOCK_REALTIME, &ts);
                if (r == CLAPET_RING_LOST) {
                    printf("%lld.%03ld %s log_records_lost=%llu\n", (long long)ts.tv_sec,
                           ts.tv_nsec / 1000000L, names[i], (unsigned long long)rd[i].lost);
                    continue;
                }
                if (msg.kind != CLAPET_KIND_LOG)
                    continue;
                for (uint32_t k = 0; k < msg.len; k++)
                    if (msg.payload[k] < 0x20 || msg.payload[k] > 0x7e)
                        msg.payload[k] = '?'; /* log text comes from untrusted components */
                printf("%lld.%03ld %s %.*s\n", (long long)ts.tv_sec, ts.tv_nsec / 1000000L,
                       names[i], (int)msg.len, (const char *)msg.payload);
            }
        }
        if (!progress)
            sim_sleep_us(20000);
    }
}
