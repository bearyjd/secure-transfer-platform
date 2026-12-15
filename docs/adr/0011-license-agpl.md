# ADR 0011: AGPL-3.0-or-later

- Register: D-25. Status in the register: **Decided**
  (owner, 2026-12-03). The repository is public. The LICENSE file was added under
  T-269; on 2026-12-14 the owner said that the decision covers `clapet/` too.

## Context

The handoff proposed AGPL-3.0-or-later. A license affects who may use and
distribute the work, and cannot be undone for copies already released.

## Default

AGPL-3.0-or-later is the intended license. No LICENSE file is added until the
owner confirms.

## Consequences

- Until a LICENSE file exists, nobody else has a license to the code.
- Dependencies must be compatible with the eventual license. Dependency
  review needs to happen before confirmation.

## Threats

None. This record is here because the register lists D-25 as provisional.

## Who confirms and what they need to see

The owner, who also decides D-24 (project name).

## When to revisit

Before the repository is made public or code is shared.
