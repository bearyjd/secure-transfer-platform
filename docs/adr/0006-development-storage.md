# ADR 0006: SD card storage for development

- Register: D-12. Status in the register: **Provisional**.

## Context

Appliances need persistent queues that survive power loss (AT-17). SD cards
wear out under write load and corrupt on abrupt power loss.

## Default

Development appliances use SD cards. An external SSD decision follows the
soak results. Retention and deletion are undefined (D-26, open); test
environments are destroyed after each run.

## Consequences

- State writes must be atomic and recoverable. No design assumes the card
  survives.
- Encrypted payloads stay encrypted at rest. Appliances do not hold payload
  decryption keys, so a lost card does not expose content. It can still expose
  metadata and queue contents.

## Threats

TM-16, TM-17.

## Who confirms and what they need to see

The owner, with wear and power-loss soak results.

## When to revisit

After the soak suite, and with D-26.
