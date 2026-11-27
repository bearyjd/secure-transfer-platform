# ADR 0003: 64 MiB maximum transfer size

- Register: D-08. Status in the register: **Provisional**.

## Context

Size limits bound memory, queue use and CDS transfer time. The true limit
depends on daily volume (D-09, open).

## Default

64 MiB per transfer, matching `max_size = 67108864` in the clapet flow
policy. SOURCE rejects larger inputs before encryption. Receivers reject
packages above the limit.

## Consequences

- The limit lives in two places, the platform configuration and the compiled
  clapet policy. They must match, because changing clapet's means building a
  new image.
- Larger real files need splitting or a policy change, neither designed.

## Threats

TM-11, TM-20.

## Who confirms and what they need to see

The owner, with an estimate of file sizes and daily volume (D-09).

## When to revisit

When D-09 is answered.
