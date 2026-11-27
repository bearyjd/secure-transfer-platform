/* clapet: SHA-256 (FIPS 180-4). Freestanding C11. */
#ifndef CLAPET_SHA256_H
#define CLAPET_SHA256_H

#include <stddef.h>
#include <stdint.h>

struct clapet_sha256 {
    uint32_t state[8];
    uint64_t length;
    uint8_t block[64];
    uint32_t used;
};

void clapet_sha256_init(struct clapet_sha256 *s);
void clapet_sha256_update(struct clapet_sha256 *s, const void *data, size_t len);
void clapet_sha256_final(struct clapet_sha256 *s, uint8_t out[32]);

#endif
