# ADR 0009: Automatic promotion of eligible LOW

- Register: D-17. Status in the register: **Provisional**.

## Context

Eligible LOW packages need to reach HIGH. Promotion can be automatic,
manual, or selective.

## Default

Automatic. Manual and selective modes are available and chosen by
configuration.

## Consequences

- No person reviews each promoted package by default. Anything eligible that
  reaches LOW-DROP is promoted.
- A LOW-DROP compromise can submit uploads on the promotion endpoint. HIGH-DROP
  must therefore treat promoted content as untrusted, verify the SOURCE
  signature and provenance, and apply the same size and format checks as any
  other ingest.
- The promotion credential can add objects only. It cannot list, read, change
  or delete (AT-20 and AT-21).

## Threats

TM-22, TM-23, TM-24.

## Who confirms and what they need to see

The owner, with D-13.

## When to revisit

Before any real data. Manual mode is the safer default if D-13 is late.
