# ADR 0010: CONTROL sees receipts and status only

- Register: D-18. Status in the register: **Provisional**.

## Context

CONTROL is Internet-connected and issues authorizations. Giving it HIGH
content would put HIGH data on the most exposed role.

## Default

CONTROL does not receive HIGH content. It receives signed receipts and status
metadata only.

## Consequences

- Receipts and status are still a feedback path (the human loop). They carry
  transfer ids, times and outcomes, and must not carry content, file names
  or other fields that could encode content.
- Receipts are signed by the receivers. CONTROL treats an unsigned or
  invalidly signed receipt as untrusted (AT-18).
- Operators cannot inspect HIGH content from CONTROL for debugging.

## Threats

TM-02, TM-09, TM-25.

## Who confirms and what they need to see

The owner, with a list of the fields in a receipt.

## When to revisit

If a requirement to view HIGH content at CONTROL appears. That would change
the exposure of HIGH data and needs its own review.
