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
- The wire parser ceiling in `docs/PROTOCOL.md` (`parser-ceiling`, 67108864)
  equals the confirmed D-08 value. It is a bound of the contract, separate
  from the configured limit. If D-08 is confirmed at a lower value, the
  configured limit drops and the ceiling can stay. If D-08 is raised above
  the ceiling, that needs a new contract version.
- Larger real files need splitting or a policy change, neither designed.

## Threats

TM-11, TM-20.

## Who confirms and what they need to see

The owner, with an estimate of file sizes and daily volume (D-09).

## When to revisit

When D-09 is answered.
