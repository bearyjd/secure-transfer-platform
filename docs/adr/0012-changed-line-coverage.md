# ADR 0012: 90% coverage of changed lines

- Register: D-28. Status in the register: **Provisional**.

## Context

The gate runs tests but nothing measures how much of a change they run.
A floor on the whole repository would let new untested code hide behind
old tested code, so the floor applies to changed lines.

## Default

At least 90% of the Go lines a task changes are run by tests. T-220
enforces it.

## Consequences

- Error paths need tests, not only the successful path.
- Coverage shows that a line ran, not that a test checked its result.
  D-29 covers that.
- A task that cannot reach the floor stops and files a request.

## Threats

TM-12.

## Who confirms and what they need to see

The owner, with the measured coverage of the first tasks built under the
check.

## When to revisit

After the first five implementing tasks that run under the check.
