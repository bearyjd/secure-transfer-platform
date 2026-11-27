/*
 * clapet: transfer framing.
 *
 * A transfer is one opaque file (for the platform: one encrypted package)
 * identified by a 16-byte id. It crosses the device as data cells, each
 * holding one chunk. Every chunk carries the whole transfer's length and
 * SHA-256, so the receiver needs no separate manifest and can verify the
 * result without any return path.
 *
 * All integer fields are little-endian.
 */
#ifndef CLAPET_CHUNK_H
#define CLAPET_CHUNK_H

#include "clapet/ring.h"

#define CLAPET_CHUNK_HEADER 72u
#define CLAPET_CHUNK_DATA   (CLAPET_CELL_PAYLOAD - CLAPET_CHUNK_HEADER)
#define CLAPET_CHUNK_TYPE_DATA 1u

struct clapet_chunk_hdr {
    uint8_t magic[4];        /* "CLPT" */
    uint8_t type;            /* CLAPET_CHUNK_TYPE_DATA */
    uint8_t reserved[3];     /* zero */
    uint8_t transfer_id[16];
    uint64_t total_len;      /* bytes in the whole transfer, >= 1 */
    uint32_t index;          /* this chunk, from 0 */
    uint32_t count;          /* chunks in the whole transfer */
    uint8_t sha256[32];      /* of the whole transfer */
};

_Static_assert(sizeof(struct clapet_chunk_hdr) == CLAPET_CHUNK_HEADER, "chunk header size");

/* Number of chunks a transfer of total_len bytes needs. */
uint64_t clapet_chunk_count(uint64_t total_len);

/* Bytes of data the chunk at this index must carry. */
uint32_t clapet_chunk_data_len(uint64_t total_len, uint32_t index);

/*
 * Structural check of one cell payload. Returns 1 only if the header is
 * well formed, the counts agree with total_len, and the payload length is
 * exactly header plus the data this chunk must carry.
 */
int clapet_chunk_valid(const uint8_t *payload, uint32_t len);

/* Fills a cell payload buffer; returns its length. data_len must equal
 * clapet_chunk_data_len(total_len, index). */
uint32_t clapet_chunk_build(uint8_t *payload, const uint8_t transfer_id[16],
                            uint64_t total_len, uint32_t index,
                            const uint8_t sha256[32], const uint8_t *data,
                            uint32_t data_len);

#endif
