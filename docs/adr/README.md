# Architecture decision records

One record per **provisional** decision in [../DECISIONS.md](../DECISIONS.md).
A record stays after its decision is confirmed.
A provisional decision is a default for synthetic-data development that a
person must confirm before real use.

These records explain a default. They do not confirm it. Only a person
changes a status in `DECISIONS.md`; an agent that thinks one should change
files `docs/requests/<task>.md`.

| ADR | Decision | Register ID |
| --- | --- | --- |
| [0001](0001-software-cds-first.md) | Software CDS (clapet) first | D-01 |
| [0002](0002-watched-directory-ingestion.md) | Watched-directory source ingestion | D-07 |
| [0003](0003-max-transfer-size.md) | 64 MiB maximum transfer size | D-08 |
| [0004](0004-throughput-target.md) | About 6 MB/s per route | D-10 |
| [0005](0005-send-twice-no-ack.md) | Send each transfer twice, no acknowledgement path | D-11 |
| [0006](0006-development-storage.md) | SD card storage for development | D-12 |
| [0007](0007-release-authority-local-policy.md) | SOURCE local policy as release authority | D-14 |
| [0008](0008-low-to-high-dual-recipient.md) | Dual-recipient encryption of promotable LOW packages | D-16 |
| [0009](0009-automatic-promotion.md) | Automatic promotion of eligible LOW | D-17 |
| [0010](0010-control-no-high-content.md) | CONTROL sees receipts and status only | D-18 |
| [0011](0011-license-agpl.md) | AGPL-3.0-or-later | D-25 |
| [0012](0012-changed-line-coverage.md) | 90% coverage of changed lines | D-28 |
| [0013](0013-mutation-kill-ratio.md) | 70% mutation kill ratio | D-29 |
| [0014](0014-unit-loop-budgets.md) | Unit loop budgets | D-30 |
| [0015](0015-planning-volume.md) | Planning figure for daily volume | D-09 |

## Template

Each record has: Status, Context, Default, Consequences, Threats, Who
confirms and what they need to see, and When to revisit.
