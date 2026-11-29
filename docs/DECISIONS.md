# Decision register

The handoff listed 26 unresolved decisions; D-27 was added after T-003, D-28 to D-30 with the factory tasks, D-31 after T-201, and D-32 from the gate hardening that followed. None is silently assumed. Each is
**decided**, **provisional** (a default for synthetic-data development that
a person must confirm before real use), or **open**.

Agents never change a status. To propose a change, write
`docs/requests/<task>.md`.

| ID | Decision | Status | Position |
| --- | --- | --- | --- |
| D-01 | Final physical CDS architecture | Provisional | Software device (clapet) first; evaluate after the first milestone and the soak suite |
| D-02 | Number of one-way paths | Decided | One device, two egress interfaces |
| D-03 | Physical diode hardware | Open | None bought. The Garland tap is not ordered. |
| D-04 | Intervening switches | Open | None needed for profiles A to C. Do not buy the TL-SG105E pair yet. |
| D-05 | Network interface assignments and wire leg | Open | Needed only for profiles B and C; designed in clapet |
| D-06 | CDS integration contract | Decided | File spool, clapet contract version 1 |
| D-07 | Source-data ingestion mechanism | Provisional | A watched local directory fed with synthetic files; removable media later |
| D-08 | Maximum transfer size | Provisional | 64 MiB. The wire parser ceiling in the contract equals the confirmed D-08 value (ADR 0003) |
| D-09 | Daily transfer volume | Open | Needed to size queues and storage |
| D-10 | Throughput | Provisional | About 6 MB/s per route is accepted for now |
| D-11 | Retry and redundancy | Provisional | Each transfer sent twice; no acknowledgement path |
| D-12 | Persistent storage | Provisional | SD card for development; external SSD decision after soak results |
| D-13 | Exact HIGH and LOW handling policies | Open | Must be written by the owner before any real data. Includes how sensitive provenance appears on the printed label; contract version 1 defines only the plaintext label for synthetic data |
| D-14 | Independent release authority | Provisional | SOURCE's local policy file, changed only by reimaging |
| D-15 | Physical enforcement of cloud promotion | Decided | Logical only; described as such everywhere |
| D-16 | LOW-to-HIGH encryption compatibility | Provisional | SOURCE encrypts promotable LOW packages to both recipient sets |
| D-17 | Automatic promotion of all eligible LOW | Provisional | Automatic, with manual and selective modes available |
| D-18 | CONTROL may view HIGH content | Provisional | No. Receipts and status only. |
| D-19 | Key provisioning and rotation | Open | Development keys generated per run; production scheme not designed |
| D-20 | Cloud provider and regulatory authorization | Open | DigitalOcean for testing with synthetic data only |
| D-21 | Exact Brother printer model | Open | Verify hardware before printer integration |
| D-22 | Display revision and mounting | Open | Measure before any enclosure work |
| D-23 | Power supply quantities | Open | Confirm four were ordered |
| D-24 | Project and repository name | Open | `secure-transfer-platform` is a placeholder |
| D-25 | License | Provisional | AGPL-3.0-or-later, as the handoff proposed; no LICENSE file added until confirmed |
| D-26 | Retention, deletion and backup | Open | None defined; test environments are destroyed after each run |
| D-27 | Vulnerability database used by the gate | Decided | Latest database, no older than 7 days at scan time (`VULNDB_MAX_AGE_DAYS`). A stale or future-dated snapshot fails the gate. Not pinned. |
| D-28 | Coverage floor for changed lines | Provisional | At least 90% of the Go lines a task changes are run by tests (ADR 0012) |
| D-29 | Mutation kill ratio for changed functions | Provisional | Tests catch at least 70% of the mutants of the functions a task changes (ADR 0013) |
| D-30 | Unit loop budgets | Provisional | At most 20 functions in a task's unit spec and 5 attempts per function, then stop with a request (ADR 0014) |
| D-31 | Network use before checks run | Open | The Makefile header names two networked steps that run before any check: building the dev image on a cold cache (base pulled by digest, Go tools installed, vulnerability database fetched) and `dev-deps` downloading the modules in go.sum (dormant while go.sum is empty). `make gate-selftest` and the gate both reach them. AGENTS.md rule 6 forbids network in tests; D-27 requires a fresh, unpinned database. Owner to choose: allow network for these setup steps only, pre-provision the image, database and modules offline, or another split. |
| D-32 | How the gate learns an acceptance test's result | Open | `make verify-acceptance` reads the `go test -json` output of a process that runs the change's own code, so that code can report a pass for a test that fails: by printing forged events and exiting 0, by placing a `python3` in the world-writable `/go/bin`, which is first in PATH and so shadows `/usr/bin/python3`, or by swapping the events file. Reproduced against a failing `Test_AT_990`. At least `make verify` and `verify-repeat` trust `go test`'s exit status the same way (`os.Exit(0)` from `TestMain`). Owner to choose, for example: judge results from outside the change's process (a BASE-owned harness that drives the change's built code, or a result channel the change cannot write), keep the test output but trust it only for changes a person has reviewed, or another approach. |
