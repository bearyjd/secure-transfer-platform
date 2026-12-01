# Soak and fault injection

Level L5 of docs/PROCESS.md section 10. The suite runs the real programs
(`control`, `source`, `gateway`, `receiver`, `promotion`) and the real
`clapet-sim` on loopback, injects faults, mends them, and reports every
transfer lost or duplicated. All data is synthetic, and every key and
certificate is made by the run.

**No scheduled soak has been run.** What exists is the run, a timer a person has
to install, and short runs.

## Running it

The scheduled run, from the repository's root, on a host with `make`, `git`,
`python3` and podman or docker:

    tests/soak/run.sh <report directory> [rounds] [seed]

It runs in the pinned toolchain image without a network, under the engine's init
process (`--init`; podman needs `catatonit` installed for it) so that what the
kills orphan is reaped, mounts a 64 MiB tmpfs for the full disk faults, and
writes `soak-<time>-seed<n>.jsonl` and `.log` into the report directory. It exits
0 only if the report ends with the verdict `PASS`. The defaults are 500 mixed
rounds and seed 1.

`schedule/` holds a systemd service and a nightly timer for it. A person copies
them to a user's unit directory, puts a checkout of the revision to be soaked
at `~/stp-soak`, and runs `systemctl --user enable --now stp-soak.timer` (with
lingering enabled, so that it runs while the user is not logged in). Nothing
updates that checkout, and nothing tells anyone that a run failed.

The short run is the package's ordinary test, so `make verify` runs it:
`go test ./tests/soak/...` in the toolchain image. Running a part of `TestSoak`
with `-run` ends with the verdict `INCOMPLETE`.

| Flag of `TestSoak` | Meaning | Default |
| --- | --- | --- |
| `-soak.rounds` | Mixed rounds on long-lived worlds | 6 |
| `-soak.world-rounds` | Rounds before a world is replaced | 50 |
| `-soak.seed` | Chooses faults, routes and synthetic data | 1 |
| `-soak.report` | A new file for the report | none |
| `-soak.disk` | A directory on a tmpfs of at most 256 MiB, for the full disk faults | none |
| `-soak.scheduled` | Both routes of every fault; requires the report and the disk | off |

## What a run does

1. **Faults.** Each fault below on a world of its own: a deployment of
   `transferctl dev init`, two receivers, `clapet-sim`. The short run takes one
   route for each, in turn; the scheduled run takes both.
2. **Canaries.** Transfers lost, duplicated and misrouted on purpose. The run
   fails if the report does not show them.
3. **Mixed rounds.** Faults chosen by the seed, one after another on the same
   world, with up to two other transfers sent while each is being mended.
4. **Full disk**, only with `-soak.disk`.

A round injects its fault, does what an operator would (run the program again,
retry, restart the service), runs both gateways, promotion and CONTROL's sync
once each, and audits **every transfer of the world so far**. Each stage runs
once: nothing is repeated until it passes.

| Faults | What is injected |
| --- | --- |
| `kill-source-*` | SOURCE at its crash points, in `send` and in `retry` |
| `kill-gateway-*` | A gateway at its five crash points, while its request is being read, and after the drop stored the package but before it answered |
| `kill-drop-*`, `kill-low-drop-storing`, `kill-high-drop-after-promotion` | A receiver after it answered, while a body arrives, and between filling the outbox and the gateway's record |
| `kill-promotion-*`, `kill-control-syncing` | Promotion and CONTROL while their request is unanswered, and promotion after HIGH-DROP stored the bundle |
| `cds-*` | `clapet-sim` killed while writing a file; a file it takes and loses; the same bytes released twice |
| `partition-*` | A gateway, promotion and CONTROL with nobody at the address |
| `disk-*-limit-*` | A program that may make no file longer than 0, 64 or 4096 bytes (`limit/`): a write fails with "file too large" |
| `disk-*-full-*` | The tmpfs filled to its last block, or the last 16 KiB (`fullfs/`): a write fails with "no space left on device" |
| `clock-source-*` | SOURCE's `--now` before issue, at expiry and at the first and last valid second |
| `clock-control-issuing`, `clock-drops`, `clock-promotion` | `--now` a day or ten years out, or in 2001; a round of `clock-drops` sends a transfer of each route |
| `clock-certificate-expired` | A drop with a certificate that has expired by the machine's clock |

These are checked in each round, and a round in which one does not hold is a
failure:

- a disk fault stopped the work, by the system's own error or the drop's refusal;
- a `kill-*` fault and `cds-killed-midway` saw the processes they name die, at a
  crash point or by the suite's kill while they still ran; `kill-drop-receiving`
  first saw the drop ask for the body, so it was inside the request, and a kill
  during a client's request saw the request arrive;
- a clock fault shows in the programs' own answers (a refusal by SOURCE, a
  refused authorization of CONTROL's, an expired certificate) or in the times
  signed: SOURCE's manifest at an edge, the receipts of a skewed drop, the
  promotion record;
- a partition left the work pending or refused with `SERVER_UNAVAILABLE`.

The other effects, among them where in its work `kill-low-drop-storing` catches
the drop, are not checked beyond what the audit sees.

## The report

One JSON object a line: each round with its fault, route, transfers and
findings, then a summary. `lost` and `duplicated` count transfers that no round
meant to lose or duplicate; the `induced_*` counts are the canaries the report
saw. The kinds of finding are in `ledger/`:

- **LOST**: a transfer that should have been collected has no valid signed
  `COLLECTED` receipt at a drop of its route, or SOURCE, its gateway or CONTROL
  no longer shows it as done.
- **DUPLICATED**: more than one `COLLECTED` receipt of one drop for a
  transfer, or more than one record where there may be one.
- **WRONG_ROUTE**, **UNKNOWN**, **MISMATCH**, **WITHDRAWN**: something on the
  other route's path, something nobody sent, two accounts that disagree, a
  receipt no longer served.
- **UNEXPECTED**: any other state or count the injected faults do not explain,
  among them a `DUPLICATE` receipt for an upload no fault should have repeated.

A transfer is judged collected only by receipts that verify under the keys
CONTROL trusts. `CDS_SUBMITTED` and a gateway's acknowledgement are not that,
and no finding or lack of one says that anything was delivered.

## What it does not show

- Receipts carry whole seconds, and a receiver keeps one copy of receipts that
  are alike. So a drop that collected a transfer twice within one second shows
  one collection; it is seen only where a fault's count of repeats misses one.
  The faults that must cause a repeat have the drop sign it by a later clock.
- One machine, loopback and `clapet-sim`: nothing about separate machines, a
  real network or a physical cross-domain device.
- A kill is `SIGKILL` of a process. Power loss, a machine reset and a failing or
  corrupting disk are not injected; nothing here shows that what was written
  survives them.
- Clocks are skewed through `--now`, which a `production` appliance refuses. The
  machine's clock, by which TLS judges certificates, is never moved. A gateway
  is not skewed: no check of one reads a clock, and its `--now` changes nothing.
  `transferctl` and CONTROL's `sync` and `status` are not skewed.
- A full disk is a small tmpfs with free inodes, shared by the whole world. Disks
  that run out of inodes, quotas and slow disks are not covered.
- A partition is a refused connection or a lost answer, not packet loss, delay
  or a half-open connection.
- Programs run once at a time, as the gate's tests run them: no two runs of one
  program at once, and no systemd units.
- The tests are built with the race detector; the programs under test too.
- A run's choices follow from the seed; how processes interleave does not, so a
  seed repeats the schedule of faults and not every moment of a run.
