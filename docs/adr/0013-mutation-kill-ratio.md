# ADR 0013: 70% mutation kill ratio

- Register: D-29. Status in the register: **Provisional**.

## Context

A test can run a line without checking what it does. Mutation testing
makes small changes to the code and expects a test to fail for each.

## Default

Tests catch at least 70% of the mutants of the functions a task changes.
T-221 enforces it and prints the survivors.

## Consequences

- The check is slow, so it covers changed functions only and runs in the
  quality block, not in the unit loop.
- Some mutants behave the same as the original and cannot be caught,
  which is why the ratio is below 100%.
- The mutation tool is not chosen yet. It must run in the pinned image
  with no network.

## Threats

None directly.

## Who confirms and what they need to see

The owner, with the survivor lists and run times of the first tasks built
under the check.

## When to revisit

When the tool is chosen, and after the first five implementing tasks that
run under the check.
