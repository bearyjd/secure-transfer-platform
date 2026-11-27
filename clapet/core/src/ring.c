#include "clapet/ring.h"

/*
 * Concurrency: one sender, one receiver, possibly preempted at any point.
 * Each cell is guarded by a sequence lock that only the sender writes. The
 * receiver copies the cell and then checks that the version did not move.
 * The payload bytes are read while the sender may be writing them; the
 * version check discards any such copy before it is used.
 */

#define MASK (CLAPET_RING_CELLS - 1)

void clapet_ring_put(struct clapet_ring *ring, uint16_t kind, uint32_t flow_id,
                     const void *data, uint32_t len)
{
    uint64_t w = atomic_load(&ring->write_seq);
    struct clapet_cell *c = &ring->cells[w & MASK];
    uint64_t v = atomic_load(&c->version);

    if (len > CLAPET_CELL_PAYLOAD)
        len = CLAPET_CELL_PAYLOAD;

    atomic_store(&c->version, v | 1u); /* odd: write in progress */
    c->seq = w;
    c->flow_id = flow_id;
    c->len = len;
    c->kind = kind;
    __builtin_memcpy(c->payload, data, len);
    atomic_store(&c->version, (v | 1u) + 1u); /* even: stable */
    atomic_store(&ring->write_seq, w + 1u);
}

enum clapet_ring_result clapet_ring_get(const struct clapet_ring *ring,
                                        struct clapet_reader *reader,
                                        struct clapet_msg *out)
{
    uint64_t w = atomic_load(&ring->write_seq);
    uint64_t cur = reader->cursor;

    if (cur == w)
        return CLAPET_RING_EMPTY;

    if (cur > w) {
        /* Sender restarted or is misbehaving. Resynchronise. */
        reader->cursor = w;
        reader->lost++;
        return CLAPET_RING_LOST;
    }

    if (w - cur >= CLAPET_RING_CELLS) {
        /* The sender lapped us. Skip to the middle of what is still valid. */
        uint64_t next = w - CLAPET_RING_CELLS / 2;
        reader->lost += next - cur;
        reader->cursor = next;
        return CLAPET_RING_LOST;
    }

    const struct clapet_cell *c = &ring->cells[cur & MASK];
    uint64_t v1 = atomic_load(&c->version);
    if ((v1 & 1u) == 0) {
        uint32_t len = c->len;
        if (len > CLAPET_CELL_PAYLOAD)
            len = CLAPET_CELL_PAYLOAD;
        out->seq = c->seq;
        out->flow_id = c->flow_id;
        out->kind = c->kind;
        out->len = len;
        __builtin_memcpy(out->payload, c->payload, len);
        atomic_thread_fence(memory_order_seq_cst);
        if (atomic_load(&c->version) == v1 && out->seq == cur) {
            reader->cursor = cur + 1;
            return CLAPET_RING_OK;
        }
    }

    /* The cell changed under us or does not carry the expected sequence
     * number: it was overwritten, or the sender is misbehaving. Count it as
     * lost and move on; the next call re-checks for a full lap. */
    reader->cursor = cur + 1;
    reader->lost++;
    return CLAPET_RING_LOST;
}
