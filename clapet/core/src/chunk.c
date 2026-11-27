#include "clapet/chunk.h"

uint64_t clapet_chunk_count(uint64_t total_len)
{
    return (total_len + CLAPET_CHUNK_DATA - 1) / CLAPET_CHUNK_DATA;
}

uint32_t clapet_chunk_data_len(uint64_t total_len, uint32_t index)
{
    uint64_t count = clapet_chunk_count(total_len);
    if (index >= count)
        return 0;
    if ((uint64_t)index + 1 < count)
        return CLAPET_CHUNK_DATA;
    return (uint32_t)(total_len - (uint64_t)index * CLAPET_CHUNK_DATA);
}

int clapet_chunk_valid(const uint8_t *payload, uint32_t len)
{
    struct clapet_chunk_hdr h;

    if (len <= CLAPET_CHUNK_HEADER || len > CLAPET_CELL_PAYLOAD)
        return 0;
    __builtin_memcpy(&h, payload, sizeof h);
    if (h.magic[0] != 'C' || h.magic[1] != 'L' || h.magic[2] != 'P' || h.magic[3] != 'T')
        return 0;
    if (h.type != CLAPET_CHUNK_TYPE_DATA)
        return 0;
    if (h.reserved[0] || h.reserved[1] || h.reserved[2])
        return 0;
    if (h.total_len == 0)
        return 0;
    uint64_t count = clapet_chunk_count(h.total_len);
    if (count > 0xffffffffu || h.count != count || h.index >= h.count)
        return 0;
    if (len - CLAPET_CHUNK_HEADER != clapet_chunk_data_len(h.total_len, h.index))
        return 0;
    return 1;
}

uint32_t clapet_chunk_build(uint8_t *payload, const uint8_t transfer_id[16],
                            uint64_t total_len, uint32_t index,
                            const uint8_t sha256[32], const uint8_t *data,
                            uint32_t data_len)
{
    struct clapet_chunk_hdr h;

    __builtin_memset(&h, 0, sizeof h);
    h.magic[0] = 'C'; h.magic[1] = 'L'; h.magic[2] = 'P'; h.magic[3] = 'T';
    h.type = CLAPET_CHUNK_TYPE_DATA;
    __builtin_memcpy(h.transfer_id, transfer_id, 16);
    h.total_len = total_len;
    h.index = index;
    h.count = (uint32_t)clapet_chunk_count(total_len);
    __builtin_memcpy(h.sha256, sha256, 32);
    __builtin_memcpy(payload, &h, sizeof h);
    __builtin_memcpy(payload + CLAPET_CHUNK_HEADER, data, data_len);
    return CLAPET_CHUNK_HEADER + data_len;
}
