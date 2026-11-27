/*
 * clapet: one-way ring.
 *
 * A ring is a memory region that the sender maps read-write and the receiver
 * maps read-only. There is no field anywhere in it that the receiver writes,
 * so the sender cannot learn anything about the receiver: not whether it is
 * running, not how far it has read. That is the whole point. A conventional
 * ring buffer publishes a read index for flow control; that index would be a
 * reverse channel, so this ring has none and is lossy by design.
 *
 * Freestanding C11: no libc, no allocation, no system calls.
 */
#ifndef CLAPET_RING_H
#define CLAPET_RING_H

#include <stdatomic.h>
#include <stdint.h>

#define CLAPET_CELL_SIZE    2048u
#define CLAPET_CELL_HEADER  32u
#define CLAPET_CELL_PAYLOAD (CLAPET_CELL_SIZE - CLAPET_CELL_HEADER)
#define CLAPET_RING_CELLS   1024u /* must be a power of two */
#define CLAPET_RING_HEADER  4096u
#define CLAPET_RING_BYTES   (CLAPET_RING_HEADER + CLAPET_RING_CELLS * CLAPET_CELL_SIZE)

enum clapet_kind {
    CLAPET_KIND_DATA = 1, /* payload is application data for a flow */
    CLAPET_KIND_LOG = 2,  /* payload is one text log record */
};

/* On-ring layout of one cell. Only the sender ever writes it. */
struct clapet_cell {
    _Atomic uint64_t version; /* odd while the sender is writing the cell */
    uint64_t seq;             /* sequence number of this cell */
    uint32_t flow_id;
    uint32_t len;             /* bytes used in payload */
    uint16_t kind;
    uint16_t reserved0;
    uint32_t reserved1;
    uint8_t payload[CLAPET_CELL_PAYLOAD];
};

struct clapet_ring {
    _Atomic uint64_t write_seq; /* sequence number the sender will use next */
    uint8_t pad[CLAPET_RING_HEADER - sizeof(uint64_t)];
    struct clapet_cell cells[CLAPET_RING_CELLS];
};

_Static_assert(sizeof(struct clapet_cell) == CLAPET_CELL_SIZE, "cell size");
_Static_assert(sizeof(struct clapet_ring) == CLAPET_RING_BYTES, "ring size");
_Static_assert((CLAPET_RING_CELLS & (CLAPET_RING_CELLS - 1)) == 0, "power of two");

/* A private copy of one cell, taken by the receiver. Validate this copy,
 * never the ring itself: the sender is untrusted and can rewrite the ring
 * at any time. */
struct clapet_msg {
    uint64_t seq;
    uint32_t flow_id;
    uint32_t len; /* always <= CLAPET_CELL_PAYLOAD */
    uint16_t kind;
    uint8_t payload[CLAPET_CELL_PAYLOAD];
};

/* Receiver state. Lives in the receiver's private memory. */
struct clapet_reader {
    uint64_t cursor; /* next sequence number expected */
    uint64_t lost;   /* cells known to have been missed */
};

enum clapet_ring_result {
    CLAPET_RING_EMPTY = 0, /* nothing new */
    CLAPET_RING_OK = 1,    /* *out holds one consistent cell */
    CLAPET_RING_LOST = 2,  /* cells were missed; reader->lost was advanced */
};

/* Sender side. Never blocks, never fails, never reads receiver state.
 * len is clamped to CLAPET_CELL_PAYLOAD. */
void clapet_ring_put(struct clapet_ring *ring, uint16_t kind, uint32_t flow_id,
                     const void *data, uint32_t len);

/* Receiver side. Works on a read-only mapping. */
enum clapet_ring_result clapet_ring_get(const struct clapet_ring *ring,
                                        struct clapet_reader *reader,
                                        struct clapet_msg *out);

#endif
