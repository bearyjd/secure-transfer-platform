/* Unit tests for the freestanding core: ring, chunk framing, SHA-256, guard. */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "clapet/chunk.h"
#include "clapet/guard.h"
#include "clapet/ring.h"
#include "clapet/sha256.h"

static int failures;
#define CHECK(cond) do { if (!(cond)) { failures++; \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)

static struct clapet_ring *new_ring(void)
{
    struct clapet_ring *r = aligned_alloc(4096, CLAPET_RING_BYTES);
    memset(r, 0, CLAPET_RING_BYTES);
    return r;
}

static void test_ring_basic(void)
{
    struct clapet_ring *r = new_ring();
    struct clapet_reader rd = { 0, 0 };
    static struct clapet_msg m;

    CHECK(clapet_ring_get(r, &rd, &m) == CLAPET_RING_EMPTY);
    clapet_ring_put(r, CLAPET_KIND_DATA, 7, "hello", 5);
    CHECK(clapet_ring_get(r, &rd, &m) == CLAPET_RING_OK);
    CHECK(m.seq == 0 && m.flow_id == 7 && m.len == 5 && m.kind == CLAPET_KIND_DATA);
    CHECK(!memcmp(m.payload, "hello", 5));
    CHECK(clapet_ring_get(r, &rd, &m) == CLAPET_RING_EMPTY);

    /* Wrap around many times while keeping up: nothing is lost. */
    for (uint32_t i = 1; i < 5 * CLAPET_RING_CELLS; i++) {
        clapet_ring_put(r, CLAPET_KIND_DATA, i, &i, sizeof i);
        CHECK(clapet_ring_get(r, &rd, &m) == CLAPET_RING_OK);
        CHECK(m.seq == i && m.flow_id == i);
    }
    CHECK(rd.lost == 0);

    /* Oversized input is clamped, never overflows a cell. */
    static uint8_t big[CLAPET_CELL_PAYLOAD + 100];
    clapet_ring_put(r, CLAPET_KIND_DATA, 1, big, sizeof big);
    CHECK(clapet_ring_get(r, &rd, &m) == CLAPET_RING_OK && m.len == CLAPET_CELL_PAYLOAD);
    free(r);
}

static void test_ring_lapped(void)
{
    struct clapet_ring *r = new_ring();
    struct clapet_reader rd = { 0, 0 };
    static struct clapet_msg m;
    uint32_t n = 3 * CLAPET_RING_CELLS + 17;

    for (uint32_t i = 0; i < n; i++)
        clapet_ring_put(r, CLAPET_KIND_DATA, i, &i, sizeof i);
    CHECK(clapet_ring_get(r, &rd, &m) == CLAPET_RING_LOST);
    CHECK(rd.lost == n - CLAPET_RING_CELLS / 2);
    /* After resynchronising, the rest arrives in order with no gaps. */
    uint64_t expect = rd.cursor;
    while (clapet_ring_get(r, &rd, &m) == CLAPET_RING_OK) {
        CHECK(m.seq == expect && m.flow_id == (uint32_t)expect);
        expect++;
    }
    CHECK(expect == n);
    free(r);
}

static void test_ring_hostile_writer(void)
{
    struct clapet_ring *r = new_ring();
    struct clapet_reader rd = { 0, 0 };
    static struct clapet_msg m;

    /* A sender that lies about length cannot make the reader overrun. */
    clapet_ring_put(r, CLAPET_KIND_DATA, 1, "x", 1);
    r->cells[0].len = 0xffffffffu;
    CHECK(clapet_ring_get(r, &rd, &m) == CLAPET_RING_OK && m.len == CLAPET_CELL_PAYLOAD);

    /* A sender that rewinds its counter only causes a resynchronisation. */
    for (int i = 0; i < 10; i++)
        clapet_ring_put(r, CLAPET_KIND_DATA, 1, "x", 1);
    while (clapet_ring_get(r, &rd, &m) == CLAPET_RING_OK)
        ;
    atomic_store(&r->write_seq, 3);
    CHECK(clapet_ring_get(r, &rd, &m) == CLAPET_RING_LOST && rd.cursor == 3);

    /* A cell left "in progress" is reported lost, not returned. */
    clapet_ring_put(r, CLAPET_KIND_DATA, 1, "x", 1);
    atomic_store(&r->cells[3].version, atomic_load(&r->cells[3].version) | 1u);
    CHECK(clapet_ring_get(r, &rd, &m) == CLAPET_RING_LOST);
    free(r);
}

/* Stress: a writer running flat out against a reader. Every cell the reader
 * accepts must be internally consistent; torn cells must never be returned. */
struct stress { struct clapet_ring *r; uint64_t n; };

static void *writer(void *arg)
{
    struct stress *s = arg;
    static uint8_t buf[CLAPET_CELL_PAYLOAD];
    for (uint64_t i = 0; i < s->n; i++) {
        memset(buf, (int)(i * 31 + 7), sizeof buf);
        clapet_ring_put(s->r, CLAPET_KIND_DATA, (uint32_t)i, buf, 64 + (uint32_t)(i % 1900));
    }
    return 0;
}

static void test_ring_stress(void)
{
    struct stress s = { new_ring(), 400000 };
    struct clapet_reader rd = { 0, 0 };
    static struct clapet_msg m;
    pthread_t t;
    uint64_t ok = 0, torn = 0;

    pthread_create(&t, 0, writer, &s);
    for (;;) {
        enum clapet_ring_result res = clapet_ring_get(s.r, &rd, &m);
        if (res == CLAPET_RING_EMPTY) {
            if (rd.cursor >= s.n)
                break;
            continue;
        }
        if (res != CLAPET_RING_OK)
            continue;
        ok++;
        uint8_t want = (uint8_t)(m.seq * 31 + 7);
        if (m.flow_id != (uint32_t)m.seq || m.len != 64 + (uint32_t)(m.seq % 1900))
            torn++;
        for (uint32_t i = 0; i < m.len; i++)
            if (m.payload[i] != want) { torn++; break; }
    }
    pthread_join(t, 0);
    CHECK(torn == 0);
    CHECK(ok + rd.lost == s.n);
    printf("  ring stress: %llu accepted, %llu lost, %llu torn\n",
           (unsigned long long)ok, (unsigned long long)rd.lost, (unsigned long long)torn);
    free(s.r);
}

static void test_sha256(void)
{
    static const uint8_t abc[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad };
    static const uint8_t empty[32] = {
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
        0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55 };
    static const uint8_t million_a[32] = {
        0xcd, 0xc7, 0x6e, 0x5c, 0x99, 0x14, 0xfb, 0x92, 0x81, 0xa1, 0xc7, 0xe2, 0x84, 0xd7, 0x3e, 0x67,
        0xf1, 0x80, 0x9a, 0x48, 0xa4, 0x97, 0x20, 0x0e, 0x04, 0x6d, 0x39, 0xcc, 0xc7, 0x11, 0x2c, 0xd0 };
    struct clapet_sha256 s;
    uint8_t out[32];

    clapet_sha256_init(&s);
    clapet_sha256_update(&s, "abc", 3);
    clapet_sha256_final(&s, out);
    CHECK(!memcmp(out, abc, 32));

    clapet_sha256_init(&s);
    clapet_sha256_final(&s, out);
    CHECK(!memcmp(out, empty, 32));

    clapet_sha256_init(&s);
    for (int i = 0; i < 1000000 / 7; i++)
        clapet_sha256_update(&s, "aaaaaaa", 7); /* odd-sized updates cross block edges */
    clapet_sha256_update(&s, "aaaaaaa", 1000000 % 7);
    clapet_sha256_final(&s, out);
    CHECK(!memcmp(out, million_a, 32));
}

static uint32_t make_chunk(uint8_t *payload, uint64_t total, uint32_t index)
{
    static const uint8_t id[16] = { 1, 2, 3 }, sha[32] = { 9 };
    static uint8_t data[CLAPET_CHUNK_DATA];
    return clapet_chunk_build(payload, id, total, index, sha, data,
                              clapet_chunk_data_len(total, index));
}

static void test_chunk(void)
{
    uint8_t p[CLAPET_CELL_PAYLOAD];
    uint32_t len;

    CHECK(clapet_chunk_count(1) == 1);
    CHECK(clapet_chunk_count(CLAPET_CHUNK_DATA) == 1);
    CHECK(clapet_chunk_count(CLAPET_CHUNK_DATA + 1) == 2);
    CHECK(clapet_chunk_data_len(CLAPET_CHUNK_DATA + 5, 0) == CLAPET_CHUNK_DATA);
    CHECK(clapet_chunk_data_len(CLAPET_CHUNK_DATA + 5, 1) == 5);
    CHECK(clapet_chunk_data_len(CLAPET_CHUNK_DATA + 5, 2) == 0);

    len = make_chunk(p, 5000, 0);
    CHECK(len == CLAPET_CELL_PAYLOAD && clapet_chunk_valid(p, len));
    len = make_chunk(p, 5000, 2);
    CHECK(clapet_chunk_valid(p, len));

    /* Each single corruption of the frame must be caught. */
    len = make_chunk(p, 5000, 2); p[0] = 'X';              CHECK(!clapet_chunk_valid(p, len));
    len = make_chunk(p, 5000, 2); p[4] = 2;                CHECK(!clapet_chunk_valid(p, len));
    len = make_chunk(p, 5000, 2); p[6] = 1;                CHECK(!clapet_chunk_valid(p, len));
    len = make_chunk(p, 5000, 2); CHECK(!clapet_chunk_valid(p, len - 1));
    len = make_chunk(p, 5000, 2); CHECK(!clapet_chunk_valid(p, len + 1));
    len = make_chunk(p, 5000, 2); CHECK(!clapet_chunk_valid(p, CLAPET_CHUNK_HEADER));

    struct clapet_chunk_hdr h;
    len = make_chunk(p, 5000, 2); memcpy(&h, p, sizeof h); h.index = 3;
    memcpy(p, &h, sizeof h);                               CHECK(!clapet_chunk_valid(p, len));
    len = make_chunk(p, 5000, 2); memcpy(&h, p, sizeof h); h.count = 4;
    memcpy(p, &h, sizeof h);                               CHECK(!clapet_chunk_valid(p, len));
    len = make_chunk(p, 5000, 2); memcpy(&h, p, sizeof h); h.total_len = 0;
    memcpy(p, &h, sizeof h);                               CHECK(!clapet_chunk_valid(p, len));
    len = make_chunk(p, 5000, 2); memcpy(&h, p, sizeof h); h.total_len = ~0ull;
    memcpy(p, &h, sizeof h);                               CHECK(!clapet_chunk_valid(p, len));
}

/* Uses the example policy: flow 1 source->high, flow 2 source->low. */
static void test_guard(void)
{
    static struct clapet_guard g;
    static struct clapet_msg m;
    const struct clapet_flow *f;
    const struct clapet_policy *p = &clapet_policy;

    clapet_guard_init(&g, p, 1000);
    memset(&m, 0, sizeof m);
    m.kind = CLAPET_KIND_DATA;
    m.flow_id = 1;
    m.len = make_chunk(m.payload, 5000, 0);

    CHECK(clapet_guard_check(&g, 0, &m, 1000, &f) == CLAPET_PASS);
    CHECK(f && f->id == 1 && !strcmp(p->egress_names[f->egress], "high"));

    m.flow_id = 2;
    CHECK(clapet_guard_check(&g, 0, &m, 1000, &f) == CLAPET_PASS);
    CHECK(f && !strcmp(p->egress_names[f->egress], "low"));

    /* The route comes from the policy table, never from the cell. */
    m.flow_id = 1;
    CHECK(clapet_guard_check(&g, 1, &m, 1000, &f) == CLAPET_DROP_INGRESS && f == 0);
    m.flow_id = 99;
    CHECK(clapet_guard_check(&g, 0, &m, 1000, &f) == CLAPET_DROP_NO_FLOW && f == 0);
    m.flow_id = 1;
    m.kind = CLAPET_KIND_LOG;
    CHECK(clapet_guard_check(&g, 0, &m, 1000, &f) == CLAPET_DROP_KIND && f == 0);
    m.kind = CLAPET_KIND_DATA;

    m.payload[1] ^= 0xff;
    CHECK(clapet_guard_check(&g, 0, &m, 1000, &f) == CLAPET_DROP_FRAME && f == 0);
    m.len = make_chunk(m.payload, p->flows[0].max_size + 1, 0);
    CHECK(clapet_guard_check(&g, 0, &m, 1000, &f) == CLAPET_DROP_SIZE && f == 0);
    m.len = make_chunk(m.payload, p->flows[0].max_size, 0);
    CHECK(clapet_guard_check(&g, 0, &m, 1000, &f) == CLAPET_PASS);

    /* Rate limit: with time frozen, exactly the remaining burst passes. */
    clapet_guard_init(&g, p, 5000);
    uint32_t passed = 0;
    for (uint32_t i = 0; i < p->flows[0].burst + 50; i++)
        if (clapet_guard_check(&g, 0, &m, 5000, &f) == CLAPET_PASS)
            passed++;
    CHECK(passed == p->flows[0].burst);
    CHECK(g.flows[0].counts[CLAPET_DROP_RATE] == 50);
    /* One second later, one second's worth of tokens is back (capped at burst). */
    passed = 0;
    for (uint32_t i = 0; i < p->flows[0].rate; i++)
        if (clapet_guard_check(&g, 0, &m, 6000, &f) == CLAPET_PASS)
            passed++;
    CHECK(passed == p->flows[0].burst);
    /* A clock that goes backwards grants nothing. */
    CHECK(clapet_guard_check(&g, 0, &m, 10, &f) == CLAPET_DROP_RATE);
}

int main(void)
{
    test_ring_basic();
    test_ring_lapped();
    test_ring_hostile_writer();
    test_ring_stress();
    test_sha256();
    test_chunk();
    test_guard();
    if (failures) {
        fprintf(stderr, "test_core: %d failure(s)\n", failures);
        return 1;
    }
    printf("test_core: ok\n");
    return 0;
}
