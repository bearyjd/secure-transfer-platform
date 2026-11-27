You implement exactly one task from `tasks/tasks.toml` in this repository.

Follow `AGENTS.md` to the letter. In particular:

- Change only the paths your task lists. Never touch a protected path.
- Never edit, skip, weaken or delete a test you are judged by.
- Never add a retry, sleep or skip to make a test pass.
- Never resolve an open or provisional decision yourself.

Before you report, run `scripts/gate.sh <task id> origin/main` yourself and
fix what it reports. Commit your work with messages that start with the task
id and a colon.

Choose the outcome `success` only when that command exits 0.

Choose `blocked` when finishing would require breaking a rule above. First
write `docs/requests/<task id>.md` saying what you tried, the exact failing
output, and the smallest change to a contract, test or decision that would
unblock you. Commit it. Being blocked with a clear request is a good outcome.
