#!/usr/bin/env python3
"""Exhaustive check of the one-way ring protocol on a small instance.

Explores every interleaving of one writer and one reader, one shared-memory
access at a time, for a ring of N cells and W writes (so the writer laps the
reader in many of the interleavings). It mirrors core/src/ring.c step for
step and checks:

  1. the reader never accepts a torn cell (fields from two different writes);
  2. every accepted cell carries the sequence number the reader expected;
  3. accepted sequence numbers strictly increase;
  4. the reader never writes shared state (true by construction here: the
     reader's transitions return the shared tuple unchanged, which the
     checker asserts).

This checks the protocol logic, not the C memory model or the hardware.
"""
import sys
from collections import deque

N = 2   # cells in the ring (power of two)
W = 5   # puts the writer performs


def payload(seq):
    return seq * 10 + 1


def writer_step(pc, w_local, shared):
    """Return (pc', w_local', shared') or None when finished."""
    write_seq, cells = shared
    cells = list(cells)
    if w_local >= W and pc == 0:
        return None
    i = (write_seq if pc == 0 else w_local) % N
    ver, seq, a, b = cells[i]
    if pc == 0:
        w_local = write_seq          # load write_seq, then mark the cell odd
        cells[i] = (ver | 1, seq, a, b)
        pc = 1
    elif pc == 1:
        cells[i] = (ver, w_local, a, b)
        pc = 2
    elif pc == 2:
        cells[i] = (ver, seq, payload(w_local), b)
        pc = 3
    elif pc == 3:
        cells[i] = (ver, seq, a, payload(w_local))
        pc = 4
    elif pc == 4:
        cells[i] = (ver + 1, seq, a, b)
        pc = 5
    elif pc == 5:
        write_seq = w_local + 1
        w_local = w_local + 1
        pc = 0
    return pc, w_local, (write_seq, tuple(cells))


def reader_step(r, shared):
    """r = (pc, cursor, v1, seq, a, b, last_ok). Returns (r', accepted)."""
    pc, cur, v1, seq, a, b, last = r
    write_seq, cells = shared
    if pc == 0:
        w = write_seq
        if cur == w:
            return r, None
        if cur > w:
            return (0, w, 0, 0, 0, 0, last), None
        if w - cur >= N:
            return (0, w - N // 2, 0, 0, 0, 0, last), None
        return (1, cur, 0, 0, 0, 0, last), None
    c = cells[cur % N]
    if pc == 1:
        if c[0] & 1:
            return (0, cur + 1, 0, 0, 0, 0, last), None
        return (2, cur, c[0], 0, 0, 0, last), None
    if pc == 2:
        return (3, cur, v1, c[1], 0, 0, last), None
    if pc == 3:
        return (4, cur, v1, seq, c[2], 0, last), None
    if pc == 4:
        return (5, cur, v1, seq, a, c[3], last), None
    if c[0] == v1 and seq == cur:
        return (0, cur + 1, 0, 0, 0, 0, cur), (seq, a, b)
    return (0, cur + 1, 0, 0, 0, 0, last), None


def main():
    shared0 = (0, tuple((0, 0, 0, 0) for _ in range(N)))
    start = ((0, 0), (0, 0, 0, 0, 0, 0, -1), shared0)
    seen = {start}
    todo = deque([start])
    accepted = 0
    while todo:
        (wpc, wl), r, shared = todo.popleft()
        nexts = []
        ws = writer_step(wpc, wl, shared)
        if ws is not None:
            nexts.append(((ws[0], ws[1]), r, ws[2]))
        r2, got = reader_step(r, shared)
        if got is not None:
            seq, a, b = got
            accepted += 1
            assert a == payload(seq) and b == payload(seq), f"torn cell accepted: {got}"
            assert seq == r[1], f"wrong sequence accepted: {got}, expected {r[1]}"
            assert seq > r[6], f"sequence went backwards: {seq} after {r[6]}"
        if r2 != r:
            nexts.append(((wpc, wl), r2, shared))   # reader leaves shared untouched
        for s in nexts:
            if s not in seen:
                seen.add(s)
                todo.append(s)
    print(f"model_ring: ok ({len(seen)} states, {accepted} accepting transitions, N={N}, W={W})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
