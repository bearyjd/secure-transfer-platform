# ADR 0005: Send each transfer twice, no acknowledgement path

- Register: D-11. Status in the register: **Provisional**.

## Context

The CDS has no return channel, so the sender cannot learn that a transfer
arrived. Loss can only be reduced by redundancy, and confirmed only by a
signed receipt coming back through the separate CONTROL loop.

## Default

clapet sends each transfer twice (`repeat = 2` in each flow). There is no
acknowledgement path through the CDS. The receiver deduplicates by transfer
id.

## Consequences

- SOURCE can know only that a package was submitted to the CDS. It must not
  call it delivered. Delivery is confirmed only by a valid signed receipt from
  HIGH-DROP.
- If both copies are lost, nothing in the CDS notices. Detection is by
  CONTROL seeing no receipt within a deadline. The deadline is not defined.
- Duplicate arrivals are normal and must be handled safely (AT-07, AT-13).
- Same id with different content must be quarantined (AT-14).

## Threats

TM-08, TM-09, TM-10, TM-13.

## Who confirms and what they need to see

The owner, with measured loss rates from the soak suite.

## When to revisit

After the soak suite, or if any real acknowledgement mechanism is proposed.
Proposing one reopens D-02 and the reverse-communication question.
