# ADR 0015: Planning figure for daily volume

- Register: D-09. Status in the register: **Provisional**.

## Context

Queues, storage and the soak suite need a volume to size against. No
measurement or operator estimate exists.

## Default

20 transfers and 1 GiB per day. This is a placeholder, not a measurement.

## Consequences

- Sizing and soak results hold only for this figure.
- It does not change the 64 MiB per-transfer limit (D-08).

## Threats

TM-11, TM-20.

## Who confirms and what they need to see

The owner, with an estimate of real file sizes and daily counts.

## When to revisit

Before any real data, and when an estimate exists.
