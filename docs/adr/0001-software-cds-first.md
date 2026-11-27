# ADR 0001: Software CDS (clapet) first

- Register: D-01. Status in the register: **Provisional**.

## Context

The handoff assumed a separately designed physical data diode. The cross-domain
workstream produced clapet, a software device with one ingress interface and
two egress interfaces. No diode hardware has been bought (D-03 open).

## Default

Build and test everything against clapet. Evaluate after the first milestone
and the soak suite whether to keep going in software, move to a dedicated
device (profile C), or substitute hardware behind the same spool directories.

## Consequences

- Applications only see spool directories, so the device behind them can be
  replaced without changing application code.
- On one Linux host the boundary is only as strong as that host's kernel and
  directory permissions (`clapet/docs/ASSURANCE.md`).
- Timing and load side channels between clapet components are not limited.
- Nothing here is accredited and no real protected data may pass through it.

## Threats

TM-05, TM-06, TM-07, TM-18.

## Who confirms and what they need to see

The owner, after the soak suite results and an independent assessment of the
reverse-communication question (AT-23, AT-24).

## When to revisit

After the first milestone, or sooner if any assurance claim in
`clapet/docs/ASSURANCE.md` is found false.
