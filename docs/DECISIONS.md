# Decision register

The handoff listed 26 unresolved decisions. None is silently assumed. Each is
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
| D-08 | Maximum transfer size | Provisional | 64 MiB |
| D-09 | Daily transfer volume | Open | Needed to size queues and storage |
| D-10 | Throughput | Provisional | About 6 MB/s per route is accepted for now |
| D-11 | Retry and redundancy | Provisional | Each transfer sent twice; no acknowledgement path |
| D-12 | Persistent storage | Provisional | SD card for development; external SSD decision after soak results |
| D-13 | Exact HIGH and LOW handling policies | Open | Must be written by the owner before any real data |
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
| D-27 | Vulnerability database snapshot for `make verify` | Decided | Latest snapshot, not pinned. The gate fails if the snapshot is more than 7 days old or dated in the future (`VULNDB_MAX_AGE_DAYS = 7`). Each run logs the snapshot's `fetched_at`, `db_modified` and `zip_sha256`. Answers `docs/requests/T-003.md`. |
