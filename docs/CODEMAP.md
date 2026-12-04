# Code map

Where things are on `main`, as of 2026-12-04 (commit `59791bf`). It describes
what exists; it decides nothing. Where it disagrees with a contract
(ARCHITECTURE, PROTOCOL, ACCEPTANCE, PROCESS, `tasks/tasks.toml`), the
contract wins. Work in open pull requests is not listed.

Much of the code below is marked provisional by its own task: what was left
open or proposed is in `docs/requests/`, one file for each task that filed
one, and `F1.md`. The cryptographic code still
needs a person's review. Synthetic data only.

## At a glance

| Area | State |
| --- | --- |
| Contracts: schemas, vectors, acceptance interface | Written |
| Gate and its self-test | Written |
| Cross-domain device (clapet) | Simulator and seL4 target sources; see `clapet/docs/ASSURANCE.md` |
| Platform packages (`internal/`) | Written: see [Go code](#go-code) |
| Platform programs (`cmd/`) | `control`, `source`, `gateway`, `receiver`, `promotion`, `transferctl` |
| CDS adapter (`integration/cds/`) | Spool client, its check program, and a mock built only with the `cdsmock` tag |
| Acceptance tests | AT-01 to 19, 22 and 25 to 30. None for AT-20, 21, 23 or 24. `acceptance/passing.txt` is empty, and the gate requires the ids of the merged tasks instead (PROCESS section 5): today the same 26, as `python3 tools/plan.py required TASK` prints them |
| End-to-end demonstration (`tests/end-to-end/`) | `TestMilestoneDemo`, on loopback with `clapet-sim`; `make demo` shows it |
| Soak and fault injection (`tests/soak/`) | Short run in `make verify`; no scheduled soak has been run |
| Single-host appliance (`deploy/podman/`, `deploy/systemd/`) | Container images, appliance definition, systemd user units |
| Test environment | Local bench; DigitalOcean scripts. `main` records no run of `l4.sh` against a cloud, and AT-20 and AT-21 are unproven |

## Contracts

| Path | What |
| --- | --- |
| `docs/ARCHITECTURE.md` | Roles, data paths, trust boundaries |
| `docs/PROTOCOL.md` | The ten records and the sealed contents (type 11): encoding, signing, verification order, error codes |
| `docs/ACCEPTANCE.md` | What acceptance tests may call, program by program |
| `clapet/docs/CDS-INTEGRATION.md` | The CDS spool contract, version 1 |
| `docs/CDS-INTEGRATION.md` | How the platform uses that contract; where the two disagree, clapet's file wins |
| `docs/DECISIONS.md`, `docs/adr/` | Decision register and records for provisional defaults |
| `docs/THREAT-MODEL.md` | Threats |
| `schemas/*.cddl` | One schema per record, plus `common` and `sealed` |
| `tests/fixtures/vectors/` | Golden vectors and their `generate.py` |
| `acceptance/matrix.toml` | Acceptance ids, 30 |
| `acceptance/passing.txt` | Ratchet file (empty; see PROCESS section 5) |
| `tasks/tasks.toml` | Task graph, task paths, protected paths |

## Go code

Module `github.com/bearyjd/secure-transfer-platform`. Two direct
dependencies: `filippo.io/age` and `github.com/makiuchi-d/gozxing`, a QR code
library: `internal/authorization/qr` encodes with it, and
`deploy/podman/demotool` and some tests read a symbol with it.

### Programs (`cmd/`)

A run prints one JSON line and exits 0 when done or 3 when refused; 1 is a
fault and 2 a usage error. `receiver serve` is a server: it prints a readiness
line once it listens and exits 0 on SIGTERM. None parses YAML or reads an
environment variable: a program's configuration is its appliance record
(record 10), its flags and the files they name. No program reads the files in
`config/` at run time ([below](#deployment-and-test-environment)).

| Path | Role | Subcommands | Built on |
| --- | --- | --- | --- |
| `cmd/control` | CONTROL | `issue`, `label`, `sync`, `status`, `import` | `internal/authorization`, `printer`, `provenance`, `audit`, `receipts`, `crypto/mtls` |
| `cmd/source` | SOURCE | `send`, `retry`, `status` | `internal/authorization`, `policy`, `ingestion`, `manifest`, `routing`, `integration/cds`; its state is `cmd/source/internal/journal` |
| `cmd/gateway` | HIGH-GATEWAY or LOW-GATEWAY, by its appliance record | `run-once`, `status` | `internal/queue`, `crypto/mtls` |
| `cmd/receiver` | HIGH-DROP or LOW-DROP, by its appliance record | `serve` | `internal/api`, `storage`, `receipts`, `crypto/mtls` |
| `cmd/promotion` | Beside LOW-DROP: sends eligible collected LOW packages to HIGH-DROP | `run-once` | `internal/receipts`, `crypto/mtls` |
| `cmd/transferctl` | Development and administration tool | `dev init`, `authorization create`, `authorization verify`, `package inspect`, `receipt verify`, `config check` | `internal/authorization`, `policy`, `provenance`, `receipts` |

`control label` draws a PNG; it drives no printer. `transferctl` opens no
connection and its interface is fixed by no contract
(`docs/requests/T-110.md`). The usage and the limits of each program are in
the comment at the top of its `main.go`.

### CDS adapter (`integration/cds`)

The client of the device's file spool. A package is opaque bytes to it.

| Path | What |
| --- | --- |
| `submit.go` | `Submit`, `CheckSubmissionFlow`: SOURCE's side, into a flow directory of the ingress spool |
| `status.go` | `TransferStatus`: how far a submission got through the device |
| `receive.go` | `Receive`: a gateway's side, from an egress spool |
| `input.go` | `ParseRoute`, `ParseTransferID`, `ParsePackageName`, `ParseMaxPackageSize` |
| `check/` | The check program of ACCEPTANCE section 4: `submit`, `status`, `receive` |
| `mock/` | Stand-in for the device in unit tests; built only with the `cdsmock` tag and refuses a production configuration |
| `internal/appliance/` | Reads the environment name from record 10, for the mock |

### `internal/crypto`

The only place services reach cryptography. Wraps the standard library and
`age`; implements no primitive.

| File | Entry points |
| --- | --- |
| `crypto.go` | Package rules, parser ceiling |
| `digest.go` | `Sum`, `CheckDigest`, `KeyIDOf` |
| `sign.go` | `NewSigningKey`, `GenerateSigningKey`, `NewVerifyKey` (Ed25519) |
| `encrypt.go` | `NewRecipient`, `GenerateIdentity`, `ParseIdentity`, `Encrypt`, `Decrypt` (age, X25519) |
| `random.go` | `Random`: the system's random source |
| `mtls/` | `NewClient`, `NewServer`, `Role`: TLS 1.3 with pinned certificates on both ends (provisional, `docs/requests/T-011.md`) |

Its tests include golden vectors (`testdata/`), fuzz tests and checks that
keys are not printed.

### Records

| Path | What |
| --- | --- |
| `internal/authorization` | Record 1: `New`, `Sign`, `VerifyRecord`, `CheckWindow`, `Verifier`; `EncodeLabel`, `DecodeLabel` for the label text |
| `internal/authorization/wire` | The CBOR profile, the signed envelope (`OpenSigned`, `Sign`, `NewKeySet`) and the reason codes that the other record packages share |
| `internal/authorization/appliance` | Record 10: `Parse` |
| `internal/authorization/qr` | The label's QR symbol (provisional parameters, `docs/requests/T-020.md`) |
| `internal/authorization/check` | The check program of ACCEPTANCE section 3: `verify` |
| `internal/provenance` | Record 2, the five Ws |
| `internal/manifest` | Records 3 and 4 and the sealed contents, SOURCE's side: `Sign`, `Verify`, `Build`, `Open`, `Seal`, `Unseal` |
| `internal/queue/pkgrecord` | Records 3 and 4 as a gateway reads them: `Verify`, `VerifyManifest` |
| `internal/receipts` | The cloud side: package and manifest (`OpenPackage`, `OpenManifest`), collection receipt (`SignReceipt`, `OpenReceipt`), promotion record and bundle (`SignPromotion`, `OpenPromotion`, `ParseBundle`, `CheckBundle`), local audit event (`EncodeLocalEvent`) |

### Services' parts

| Path | Used by | What |
| --- | --- | --- |
| `internal/policy` | SOURCE | The release policy file, a synthetic test format: `Parse`, `Release` |
| `internal/ingestion` | SOURCE | Takes one file from the ingest directory: `MayTake`, `Take` |
| `internal/routing` | SOURCE | A route's flow directory and recipient keys: `Flow`, `OpenFlow`, `Look`, `ReadKeys`, `Select` |
| `cmd/source/internal/journal` | SOURCE | The state directory: one record and one package for each transfer id |
| `internal/printer` | CONTROL | Draws the label picture: `Render` |
| `internal/audit` | CONTROL | Judges the receipts a drop serves and keeps them: `ParseList`, `Check`, `ReadInbox`, `Open` (the ledger), `State`. It writes no audit event (`docs/requests/T-100.md`) |
| `internal/queue` | Gateways | Intake from the egress spool, the persistent queue, one upload attempt for each queued package a run: `Run`, `Status`, `ParseAnswer` |
| `internal/api` | Receivers | The HTTP interface behind `crypto/mtls`: `New` |
| `internal/storage` | Receivers | Collected and held packages, signed receipts, audit records, LOW-DROP's promotion outbox: `Open`, `Commit`, `Hold`, `OpenOutbox` |

## Acceptance tests (`tests/acceptance/`)

They build the program under test, run it and judge it from outside; nothing
there imports the code under test.

| Path | What |
| --- | --- |
| `at*_test.go` | `Test_AT_NN`, one per id |
| `self*_test.go` | Self-tests: each body against fake programs |
| `authz`, `cds`, `source`, `opened`, `gateway`, `receiver`, `promotion`, `control`, `network` `_test.go` | Shared bodies and helpers by program kind |
| `judge/` | Runs programs under the common rules |
| `records/` | Writes the shared records |
| `contract/` | Reads and verifies the shared records, for the tests and the fake programs; checked against golden vectors |
| `netkit/` | Test certificates, clients and servers |
| `cdssim/` | Builds and runs the real `clapet-sim` |
| `agehead/`, `ageopen/` | Read the header of a package's ciphertext; open one with a key the test made (`filippo.io/age`) |
| `leak/` | Looks for content or provenance left in clear |
| `fake/` | Fake programs: `authz`, `cds`, `source`, `gateway`, `receiver`, `promotion`, `control`, `probe`; `kit/` is shared code |
| `unnamed/` | Helper package |

## Other tests

| Path | What |
| --- | --- |
| `tests/end-to-end/` | `TestMilestoneDemo`: the sixteen steps of HANDOFF section 30 for one HIGH and one LOW transfer, then two rejection cases, with the real programs and `clapet-sim` on loopback. Its README lists what it does not show |
| `tests/soak/` | `TestSoak`: faults, canaries and mixed rounds against the real programs, reporting transfers lost or duplicated. `run.sh` and `schedule/` are the scheduled run, which a person has to install; `limit/`, `fullfs/` and `ledger/` are its helpers |

`make verify` runs both among the other tests, the soak as its short run.

## Gate

`scripts/gate.sh TASK BASE` is the entry point; CI runs it from
`.github/workflows/gate.yml`. Order and rules: PROCESS section 4.

| Path | What |
| --- | --- |
| `Makefile` | `verify`, `verify-acceptance`, `verify-repeat`, `verify-judged`, `verify-red`, `gate-selftest`, `demo`, `dev-shell` |
| `tools/plan.py` | Plan checks, task paths, ready tasks, task briefs (`test_plan.py` tests it) |
| `tools/refdecode.py` | Reference decoder in Python that cross-checks the golden vectors (`test_refdecode.py` tests it) |
| `tools/rulecheck/` | AGENTS.md rules 3, 5, 6 and 7 as checks: `lint` (no skip, sleep, retry or network in tests; no crypto import outside `internal/crypto`) and `judged` (a judged acceptance test that lost a failing check). Nothing here checks rule 4 |
| `tools/verifyred/` | New tests must fail on base and pass on the branch |
| `scripts/check-*.py` | Acceptance results, read-only mounts, vulnerability snapshot age |
| `scripts/export-*.py` | Trees taken from git objects for the judged and red-first steps |
| `scripts/dev-*` | Toolchain image identity |
| `scripts/gate-selftest*.py` | Runs the fixtures and checks the runner |
| `scripts/run-task.sh` | Starts one agent on one task without the plugin |
| `tests/gate-selftest/` | Fixtures: `cases.toml` and `patches/` |
| `deploy/dev/` | Pinned toolchain image, lint config, vulnerability database fetch |

`make verify` also runs clapet's tests, `tools/refdecode.py`, and the Python
tests of `deploy/podman/` and `deploy/digitalocean/` through the
`definition_test.go` of each. Those start no container and reach no cloud.

## Agent workflow (`.paseo/plugins/playbooks/`)

`task.yaml` runs one task and `milestone.yaml` the ready ones; `roles/` holds
implementer, reviewer, planner and integrator. `spike_*.yaml` are the T-200
experiments, written up in `docs/spikes/`. See PROCESS section 12.

## Cross-domain device (`clapet/`)

| Path | What |
| --- | --- |
| `core/` | Guard, chunking, ring, SHA-256 and policy headers (C) |
| `sim/` | `clapet-sim`: ingress, guard, egress and audit processes |
| `target/microkit/` | seL4 Microkit protection domains |
| `policy/`, `tools/` | Example policy, policy compiler, system generator |
| `tests/` | Core, policy, end-to-end, ring model and seL4 checks |

Start at `clapet/README.md`.

## Deployment and test environment

| Path | What |
| --- | --- |
| [`deploy/podman/`](../deploy/podman/README.md) | Single-host appliance (ARCHITECTURE, profile A) for rootless podman: `Containerfile` with one image for each of the six programs, one for `clapet-sim` and one for `demotool`; `appliance.py` builds, initialises and runs it; `demo.py` runs the milestone demonstration in containers, with `demotool/` as its helper, which no service runs. Provisional (`docs/requests/T-120.md`) |
| [`deploy/systemd/`](../deploy/systemd/README.md) | systemd user units that start those containers; `appliance.py render-systemd` fills them in |
| `config/*.example.yaml` | Examples for a person to read; no program reads them at run time. `source.example.yaml` is an example release policy, in the JSON that `source --policy` takes. `control.example.yaml` describes an appliance record and the flags of `control issue` and `control label`; it does not list `sync`, `status` or `import`. The gateway, receiver and promotion files each list the flags of one command (`gateway run-once`, `receiver serve`, `promotion run-once`). Tests read four of the seven: `internal/policy` parses the source one, `cmd/gateway` holds both gateway files to the program's flags, and `cmd/promotion` does the same for its one. No test reads the control file or the two receiver files |
| [`deploy/virtual/`](../deploy/virtual/README.md) | Local bench: `clapet-sim` and stand-in appliance containers. It predates the programs and does not run them |
| [`deploy/digitalocean/`](../deploy/digitalocean/README.md) | Create, test, destroy and reap scripts. `l4.sh` with `l4/` creates a run, deploys the programs on three hosts, probes them and destroys it; `inventory.py`, `leftovers.py`, `deadline.py` and `account.py` guard the account and the run's lifetime |
| [`infrastructure/`](../infrastructure/README.md) | OpenTofu definition |

`deploy/podman/demo.py` and the local bench start containers, so neither
`make verify` nor CI runs them. `make verify` does not run
`infrastructure/check.sh` or the tests of `deploy/virtual/`. The
DigitalOcean README records one live run of the local bench there, on
2026-12-01, and no run of `l4.sh`: nothing on `main` is L4 evidence.

## Other

- `docs/HANDOFF.md`: master engineering handoff.
- `docs/requests/`: what blocked or was left provisional, by task; `F1.md` is the request behind D-33.
- `hardware/BOM.md`: hardware list.
- `renovate.json`: dependency updates, Go modules only.
