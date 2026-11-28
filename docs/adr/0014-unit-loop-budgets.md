# ADR 0014: unit loop budgets

- Register: D-30. Status in the register: **Provisional**.

## Context

The unit loop builds one function at a time. Without a limit it can run
forever, or hide a task that is too large.

## Default

At most 20 functions in a task's unit spec and 5 attempts per function.
Past either limit the run stops and the agent files
`docs/requests/<task>.md`.

## Consequences

- A task needing more than 20 functions is split by the lead.
- Five attempts matches the existing gate loop limit in `task.yaml`.
- T-200 has to show that the playbook plugin can bound this loop. If it
  cannot limit attempts per function, this record is revised.

## Threats

None directly.

## Who confirms and what they need to see

The owner, with the T-200 spike report and the attempts used per function
in the first tasks.

## When to revisit

After T-200, and again after the first five implementing tasks.
