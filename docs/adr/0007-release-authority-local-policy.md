# ADR 0007: SOURCE local policy as release authority

- Register: D-14. Status in the register: **Provisional**.

## Context

CONTROL signs authorizations, but a compromised CONTROL must not be able to
pick arbitrary routes or release anything it likes. Something independent of
CONTROL has to decide what may go where.

## Default

SOURCE's local policy file is the independent release authority. It changes
only by reimaging SOURCE. SOURCE sends a transfer only if a valid, unexpired
authorization from an authorized issuer is consistent with that policy.

## Consequences

- Compromise of CONTROL alone is limited to what the SOURCE policy allows.
- Compromise of SOURCE is not limited by anything. A person with access to
  SOURCE's image or policy is a release authority.
- Policy changes are slow and physical. That is intended.
- The exact HIGH and LOW handling rules inside the policy are not written
  (D-13, open). Until then the policy file is a placeholder for development.

## Threats

TM-01, TM-02, TM-03, TM-04, TM-14.

## Who confirms and what they need to see

The owner, together with D-13.

## When to revisit

When D-13 is answered, or when key provisioning (D-19) is designed.
