/* The few C library routines the compiler may call, and tiny print helpers. */
#include <stddef.h>
#include <stdint.h>
#include <microkit.h>

void *memcpy(void *dst, const void *src, size_t n)
{
    uint8_t *d = dst;
    const uint8_t *s = src;
    while (n--)
        *d++ = *s++;
    return dst;
}

void *memset(void *dst, int c, size_t n)
{
    uint8_t *d = dst;
    while (n--)
        *d++ = (uint8_t)c;
    return dst;
}

/*
 * Logging. Each protection domain writes whole lines to its own one-way log
 * ring; only the audit domain prints. No domain can see another's log.
 */
#include "clapet/ring.h"

uintptr_t log_ring; /* patched by the Microkit tool; zero in the audit domain */

static char line[256];
static uint32_t used;

void log_str(const char *s)
{
    while (*s && used < sizeof line)
        line[used++] = *s++;
}

void log_u64(uint64_t v)
{
    char buf[21];
    int i = 20;
    buf[i] = 0;
    do {
        buf[--i] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    log_str(buf + i);
}

void log_bytes(const uint8_t *p, uint32_t n)
{
    for (uint32_t i = 0; i < n && used < sizeof line; i++)
        line[used++] = p[i] >= 0x20 && p[i] <= 0x7e ? (char)p[i] : '?';
}

void log_end(void)
{
    clapet_ring_put((struct clapet_ring *)log_ring, CLAPET_KIND_LOG, 0, line, used);
    used = 0;
}
