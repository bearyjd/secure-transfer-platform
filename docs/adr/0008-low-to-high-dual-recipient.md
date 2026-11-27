# ADR 0008: Dual-recipient encryption of promotable LOW packages

- Register: D-16. Status in the register: **Provisional**.

## Context

LOW content may later be promoted to HIGH. LOW infrastructure must never hold
a HIGH private key, and HIGH must be able to read promoted content.

## Default

SOURCE encrypts each promotable LOW package to both the LOW and HIGH recipient
sets, using the age wrappers in `internal/crypto`. Only SOURCE decides at
encryption time which packages are promotable.

## Consequences

- Promotion is a logical, upload-only application path. It is not physically
  enforced and is never described as such (D-15).
- A package marked promotable cannot later be made unreadable to HIGH.
- Because HIGH can read it, LOW recipients and HIGH recipients see the same
  plaintext. Any content that must stay out of HIGH must not be marked
  promotable.
- Provenance must travel with the package and survive promotion (AT-19).

## Threats

TM-21, TM-22, TM-23.

## Who confirms and what they need to see

The owner, once D-13 defines which LOW content may be promoted.

## When to revisit

With D-13 and D-19.
