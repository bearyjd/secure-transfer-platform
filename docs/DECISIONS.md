# Decision register

The handoff listed 26 unresolved decisions; D-27 was added after T-003, D-28 to D-30 with the factory tasks, D-31 after T-201, D-32 from the gate hardening that followed, and D-33 from the request in `docs/requests/F1.md`. None is silently assumed. Each is
**decided**, **provisional** (a default for synthetic-data development that
a person must confirm before real use), or **open**.

D-34 to D-38 are the owner's answers of 2026-12-02 to 2026-12-11
(`docs/requests/D-34.md`). D-39 comes from `docs/requests/D-39.md`.

Agents never change a status. To propose a change, write
`docs/requests/<task>.md`.

| ID | Decision | Status | Position |
| --- | --- | --- | --- |
| D-01 | Final physical CDS architecture | Provisional | Software device (clapet) first; evaluate after the first milestone and the soak suite |
| D-02 | Number of one-way paths | Decided | One device, two egress interfaces |
| D-03 | Physical diode hardware | Provisional | Owner, 2026-12-11, provisional: buy none until the evaluation D-01 calls for. None bought; the Garland tap is not ordered. |
| D-04 | Intervening switches | Provisional | Owner, 2026-12-11, provisional: none, and buy none before the D-01 evaluation. None is needed for profiles A to C; do not buy the TL-SG105E pair yet. |
| D-05 | Network interface assignments and wire leg | Provisional | Owner, 2026-12-11, provisional: assign nothing yet. Needed only for profiles B and C; designed in clapet. |
| D-06 | CDS integration contract | Decided | File spool, clapet contract version 1 |
| D-07 | Source-data ingestion mechanism | Provisional | A watched local directory fed with synthetic files; removable media later |
| D-08 | Maximum transfer size | Provisional | 64 MiB. The wire parser ceiling in the contract equals the confirmed D-08 value (ADR 0003) |
| D-09 | Daily transfer volume | Provisional | Planning figure of 20 transfers and 1 GiB per day, a placeholder and not a measurement (ADR 0015) |
| D-10 | Throughput | Provisional | About 6 MB/s per route is accepted for now |
| D-11 | Retry and redundancy | Provisional | Each transfer sent twice; no acknowledgement path |
| D-12 | Persistent storage | Provisional | SD card for development; external SSD decision after soak results |
| D-13 | Exact HIGH and LOW handling policies | Open | Must be written by the owner before any real data. Includes how sensitive provenance appears on the printed label; contract version 1 defines only the plaintext label for synthetic data |
| D-14 | Independent release authority | Provisional | SOURCE's local policy file, changed only by reimaging |
| D-15 | Physical enforcement of cloud promotion | Decided | Logical only; described as such everywhere |
| D-16 | LOW-to-HIGH encryption compatibility | Provisional | SOURCE encrypts promotable LOW packages to both recipient sets |
| D-17 | Automatic promotion of all eligible LOW | Provisional | Automatic, with manual and selective modes available |
| D-18 | CONTROL may view HIGH content | Provisional | No. Receipts and status only. |
| D-19 | Key provisioning and rotation | Provisional | Owner, 2026-12-12, provisional: hybrid post-quantum age recipients (ML-KEM-768 with X25519, `age` v1.4.0) are the chosen direction, replacing the choice of 2026-12-11 to keep X25519 first. Nothing on `main` uses them yet: X25519 stays what the code does until a task, a contract change and a person's cryptographic review say otherwise, and it stays the fallback. The sample modules of T-252 (`internal/crypto/samples/`, not merged) are for trying the choice; the owner will replace them with better ones. The production scheme is not designed. Earlier position (2026-12-11): X25519 recipients for synthetic data now; hybrid later, after a person's review. Before that: Development keys generated per run; production scheme not designed. Intended direction: hybrid post-quantum age recipients, subject to a person's cryptographic review |
| D-20 | Cloud provider and regulatory authorization | Open | DigitalOcean for testing with synthetic data only |
| D-21 | Exact Brother printer model | Open | Verify hardware before printer integration |
| D-22 | Display revision and mounting | Open | Measure before any enclosure work |
| D-23 | Power supply quantities | Open | Confirm four were ordered |
| D-24 | Project and repository name | Decided | Keep `secure-transfer-platform` |
| D-25 | License | Decided | AGPL-3.0-or-later (ADR 0011). The text is in LICENSE, added after a check that dependencies are compatible (T-269) |
| D-26 | Retention, deletion and backup | Open | None defined for real use. Development keeps nothing beyond a run; test environments are destroyed after each run |
| D-27 | Vulnerability database used by the gate | Decided | Latest database, no older than 7 days at scan time (`VULNDB_MAX_AGE_DAYS`). A stale or future-dated snapshot fails the gate. Not pinned. |
| D-28 | Coverage floor for changed lines | Provisional | At least 90% of the Go lines a task changes are run by tests (ADR 0012) |
| D-29 | Mutation kill ratio for changed functions | Provisional | Tests catch at least 70% of the mutants of the functions a task changes (ADR 0013) |
| D-30 | Unit loop budgets | Provisional | At most 20 functions in a task's unit spec and 5 attempts per function, then stop with a request (ADR 0014) |
| D-31 | Network use before checks run | Decided | Network is allowed for the setup steps only: building the pinned dev image, fetching the vulnerability database (D-27) and downloading the modules in go.sum. Checks then run with no network. Whether the gate already enforces this has not been verified |
| D-32 | How the gate learns an acceptance test's result | Decided | Judge results from outside the change's process: a harness taken from the base branch drives the change's built programs, and the code under test is isolated from the results. Not yet built. Until it is, a passing gate finds mistakes, not forgery, and a person reviews every change |
| D-33 | Separating CONTROL's networked sync from its records | Decided | Option C of `docs/requests/F1.md`: sync writes only an inbox, and an offline import verifies receipts into records that sync cannot write. Signed receipt counts (option D) are not decided; without them a withheld receipt is not detected |
| D-34 | How the release ships | Provisional | Owner, 2026-12-04, provisional, in the owner's words and by accepting an agent's recommendation: as containers, one image for each service from one Containerfile. The owner's words: podman compatibility is fine, Docker is probable but not guaranteed; an agent reads that as rootless podman 5 required, Docker neither tested nor promised: `docs/requests/D-34.md` |
| D-35 | Whether a TLS identity is bound to one drop | Provisional | Owner, 2026-12-04, provisional, accepting an agent's recommendation: yes, in two steps. One key under both drops is refused, and each role certificate names its drop. Both are on `main`; the refusal works within one process only, and a key used by two programs is not found; no person has reviewed the code: `docs/requests/D-34.md` |
| D-36 | How AT-20 and AT-21 are judged | Provisional | Owner, 2026-12-04, provisional, accepting an agent's recommendation: the 11 choices of a request, T-131, that is not on `main`. Reach probes count in AT-21; a log is not proof; whether a report is genuine stays uncovered (TM-38). Neither id is reported as passing until a judged test exists: `docs/requests/D-34.md` |
| D-37 | Time budget of the acceptance self-tests | Provisional | Owner, 2026-12-03, provisional, choosing the recommended option: 150 seconds a pass in place of 60, to be lowered again, if it fits, once the self-tests cost less: `docs/requests/D-34.md` |
| D-38 | A person's cryptographic review before real use | Provisional | Owner, 2026-12-02, provisional, accepting an agent's recommendation: cryptographic code that no person has reviewed is accepted for the demonstration only, with synthetic keys. A person's review stays a hard condition for anything real: `docs/requests/D-34.md` |
| D-39 | Whether the judged acceptance tests fail a run whose standard output or standard error holds a secret | Provisional | Owner, 2026-12-05, provisional: option C with C1. The judged tests of SOURCE, the gateway, the receiver, promotion and CONTROL are to fail a run whose standard output or standard error holds a private key the program was given, a content, a provenance text made at random, or a package the test made; fixed texts and other bodies are not registered. The contract changes first; nothing on `main` judges this yet. The forms looked for are not the limit of the rule. How much of a key is enough to fail stays open and needs a person. Later work may revisit the choice: `docs/requests/D-39.md` |
| D-40 | Which system design gives the user one crypto box, and whether a HIGH transfer may be sent on purpose through LOW infrastructure, as ciphertext | Provisional | Owner, 2026-12-05, provisional: Design 1 (today's separate paths) stays in force and AGENTS.md rule 8 is unchanged. Design 3 is to be put to the evaluation D-01 calls for, after the first milestone and the soak suite. Designs 2 and 4 to 7 are not built and not rejected; the questions of section 10 stay open for later work. No diode exists (D-03): `docs/requests/D-40.md` |
