# ADR 0004: About 6 MB/s per route

- Register: D-10. Status in the register: **Provisional**.

## Context

The clapet flow policy is `rate = 4000` cells per second, about 7.7 MB/s of
cells on the wire before framing and the repeat count are counted.

## Default

Accept about 6 MB/s per route for now. Nothing is tuned to exceed it.

## Consequences

- A 64 MiB transfer takes roughly 11 seconds on one route at that rate, and
  twice that if the repeat count is applied to wire time.
- Queue sizing depends on daily volume (D-09, open), so queue limits are
  provisional too.
- The guard's rate limit means a flood on one route cannot starve the other
  beyond the configured rate. This is a design property to be shown in
  soak tests, not yet a result.

## Threats

TM-11, TM-20.

## Who confirms and what they need to see

The owner, with soak results and the D-09 volume figure.

## When to revisit

After the soak suite.
