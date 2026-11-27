# ADR 0002: Watched-directory source ingestion

- Register: D-07. Status in the register: **Provisional**.

## Context

SOURCE has to get plaintext into the system. Real deployments will probably
use removable media; that mechanism is not designed.

## Default

SOURCE watches one local directory fed with synthetic files. Removable media
comes later and gets its own record.

## Consequences

- Ingestion is trivially scriptable in tests.
- Files in the watched directory are untrusted input: SOURCE checks size and
  completeness before encryption and never executes or renders content.
- A directory is not a media-handling policy. Malware scanning, filesystem
  type restrictions and device authorization are not addressed.

## Threats

TM-12.

## Who confirms and what they need to see

The owner, once a removable-media procedure is written.

## When to revisit

Before any real data, and before any physical SOURCE appliance is built.
