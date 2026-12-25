# Code map

Where things are in this repository. This file decides nothing: read the
documents below and the comment at the top of the file in question.

## Documents

| Path | What |
| --- | --- |
| `README.md` | What this is and what state it is in |
| `CHANGELOG.md` | What is on `main`, under Unreleased, by area; there has been no release |
| `AGENTS.md` | Rules for agents working in this repository |
| `LICENSE` | The GNU AGPL-3.0 text; the licence is AGPL-3.0-or-later (D-25, `docs/adr/0011-license-agpl.md`) |
| `THIRD-PARTY-NOTICES.md` | Licence and notice texts of the third-party code in the appliance images; no person has reviewed it |
| `docs/ARCHITECTURE.md` | Integrated architecture |
| `docs/PROTOCOL.md` | Shared records and their encoding |
| `docs/MULTIHOST.md` | The topology contract for roles on several hosts, PROVISIONAL |
| `docs/ACCEPTANCE.md` | Acceptance interface: the contract between the tests under `tests/acceptance/` and the code they judge |
| `docs/PROCESS.md` | How this gets built by agents: the gate (section 4), the ratchet (5), test levels (10), the cloud test environment (11), Paseo playbooks (12) |
| `docs/DECISIONS.md` | Decision register |
| `docs/assets/` | The project icon: `icon.svg` and a 512 pixel `icon-512.png` (the README shows it) |
| `docs/ROADMAP.md` | Planned, open, waiting on the owner, and unproven; no dates |
| `docs/adr/` | Architecture decision records |
| `docs/THREAT-MODEL.md` | Threat model |
| `docs/CDS-INTEGRATION.md` | How the platform uses the clapet contract, `clapet/docs/CDS-INTEGRATION.md` |
| `docs/HANDOFF.md` | The application handoff as supplied by the owner; a source of requirements |
| `docs/requests/` | Request files: `T-NNN.md` by task, `D-NN.md` by decision record, and `F1.md` |
| `docs/reviews/` | `T-011-mtls-agent-review.md`, an agent review, and `CRYPTO-REVIEW-DOSSIER.md` with `dossiers/`, agent-written preparation for a person's review |
| `docs/spikes/` | `factory.md`, the write-up of spike T-200, and `factory/` |
| `hardware/BOM.md` | Bill of materials |

## Contract files

| Path | What |
| --- | --- |
| `schemas/*.cddl` | One schema per record, read together with `schemas/common.cddl` (PROTOCOL) |
| `schemas/topology/` | The JSON schema of a topology file, and the single-host one (MULTIHOST) |
| `tests/fixtures/vectors/` | Golden vectors for the shared records, and `generate.py`, which generates and checks them |
| `acceptance/matrix.toml` | Acceptance matrix: one entry per required behaviour |
| `acceptance/passing.txt` | See PROCESS section 5 |
| `tasks/tasks.toml` | Task graph: each task's role, dependencies, paths and acceptance ids, and the protected paths |

## Programs (`cmd/`)

The usage of each program is in the comment at the top of its `main.go`.
`cmd/source/internal/journal` is a package, not a program.

| Path | What its comment says it is |
| --- | --- |
| `cmd/control` | The program of the CONTROL appliance (ACCEPTANCE section 9) |
| `cmd/source` | SOURCE, as ACCEPTANCE section 10 fixes it |
| `cmd/source/internal/journal` | SOURCE's memory: the state directory |
| `cmd/gateway` | The gateway program of ACCEPTANCE section 6 |
| `cmd/receiver` | HIGH-DROP or LOW-DROP, by its appliance file (ACCEPTANCE section 7); `export.go` is the offline export (section 12) |
| `cmd/promotion` | The program that runs beside LOW-DROP (ACCEPTANCE section 8) |
| `cmd/opener` | Takes one export of a drop, verifies who made everything in it, decrypts it with a recipient key and writes the content and the sealed authorization; offline (ACCEPTANCE section 13) |
| `cmd/transferctl` | The platform's command line tool for development and administration (HANDOFF section 20) |

## Packages

Each line is taken from the package's doc comment, which says more.

| Path | What |
| --- | --- |
| `integration/cds` | The platform's client of the cross-domain device's file spool |
| `integration/cds/check` | Command: drives that spool client from the command line, as ACCEPTANCE section 4 says |
| `integration/cds/mock` | Command: stands in for the cross-domain device in unit tests of other packages |
| `integration/cds/internal/appliance` | Reads the environment that record 10 names, for a test-only component of the CDS integration |
| `internal/crypto` | The only place the services reach cryptography: Ed25519 signatures, age encryption to X25519 recipients, SHA-256, and the system's random source |
| `internal/crypto/mtls` | The mutual TLS of the network programs (ACCEPTANCE section 5) |
| `internal/crypto/samples` | EXAMPLE cryptographic modules behind two small interfaces, Cipher and Signer. Provisional; no program imports it |
| `internal/crypto/samples/samplestest` | The conformance suite a module of `internal/crypto/samples` must pass |
| `internal/authorization` | Record 1 of PROTOCOL, the transfer authorization that CONTROL signs and SOURCE verifies |
| `internal/authorization/wire` | The rules of PROTOCOL that every shared record has in common |
| `internal/authorization/appliance` | Reads record 10 of PROTOCOL: an appliance's identity and configuration |
| `internal/authorization/qr` | Makes the QR symbol of a transfer authorization label |
| `internal/authorization/check` | Command: the authorization check program of ACCEPTANCE section 3 |
| `internal/authorization/internal/authztest` | What the tests of `internal/authorization` and the packages under it share |
| `internal/provenance` | Record 2 of PROTOCOL, the five Ws of a transfer |
| `internal/manifest` | The records a SOURCE makes for a package: records 3, 4 and 11 of PROTOCOL |
| `internal/policy` | SOURCE's own release authority: the release policy file of ACCEPTANCE section 10.3 |
| `internal/ingestion` | Takes one collected file from SOURCE's ingest directory (ACCEPTANCE section 10.4) |
| `internal/routing` | Keeps a transfer on its route |
| `internal/printer` | Draws the label of a transfer authorization as an image. It drives no printer |
| `internal/audit` | CONTROL's accountability (ACCEPTANCE sections 9.2 and 9.3), and retiring the batches of its inbox that `import` took |
| `internal/queue` | A gateway's persistent queue (ACCEPTANCE section 6) |
| `internal/queue/pkgrecord` | Reads records 3 and 4 of PROTOCOL |
| `internal/api` | The HTTP interface of a receiver, HIGH-DROP or LOW-DROP (ACCEPTANCE section 7) |
| `internal/fileio` | Reads a regular file up to a limit, and puts the names in a directory on storage |
| `internal/storage` | Keeps what a receiver must remember, in files (ACCEPTANCE sections 7.2 and 7.6), within limits for each upload role (`limits.go`), and gives a collected package byte for byte to the offline export |
| `internal/retrieval` | Opens an export of a drop offline: reads it, verifies the receipt and the package, decrypts and verifies the sealed contents (ACCEPTANCE sections 12.2 and 13) |
| `internal/retrieval/retrievaltest` | Makes synthetic appliance records, packages and exports for tests of retrieval |
| `internal/receipts` | Reads and writes the records of PROTOCOL that the cloud side works with: records 3, 4, 7, 8 and 9 |
| `internal/receipts/receiptstest` | Makes synthetic packages and keys for tests |

## Tests

| Path | What |
| --- | --- |
| `tests/acceptance/` | The acceptance tests: `Test_AT_NN` functions (`doc.go`) |
| `tests/acceptance/multihost` | Acceptance tests of roles on separate loopback addresses (T-266, provisional) |
| `tests/acceptance/judge` | Runs a program from outside and decides whether it kept the common rules of ACCEPTANCE section 2 |
| `tests/acceptance/records` | Writes the shared records the tests give to programs under test |
| `tests/acceptance/contract` | Reads and verifies the shared records of PROTOCOL, for the acceptance tests and their fake programs |
| `tests/acceptance/netkit` | The judge's side of the network of ACCEPTANCE section 5 |
| `tests/acceptance/cdssim` | Builds and runs the real `clapet-sim` (ACCEPTANCE section 4.5) |
| `tests/acceptance/agehead` | Reads the header of a package's ciphertext |
| `tests/acceptance/ageopen` | Opens the ciphertext of a package with a recipient key the test made |
| `tests/acceptance/leak` | Looks for what a program may not leave in clear (ACCEPTANCE sections 10.7 and 10.10) |
| `tests/acceptance/unnamed` | Opens files that have no name, and gives them one |
| `tests/acceptance/fake/` | Fake programs for the self-tests: `authz`, `cds`, `source`, `gateway`, `receiver`, `promotion`, `control`, `opener`; `probe`, for the judge's own tests; `kit`, shared code of the fakes |
| [`tests/end-to-end/`](../tests/end-to-end/README.md) | The milestone demonstration, `TestMilestoneDemo` |
| [`tests/soak/`](../tests/soak/README.md) | Soak and fault injection, on loopback. No scheduled soak has been run: `schedule/` holds `stp-soak.service` and `stp-soak.timer`, a timer a person has to install. Subdirectories `fullfs`, `ledger` and `limit` |
| [`tests/gate-selftest/`](../tests/gate-selftest/README.md) | Gate self-test fixtures: `cases.toml` and `patches/` |
| `tests/fixtures/vectors/` | See [Contract files](#contract-files) |

## Gate and tools

`scripts/gate.sh TASK_ID BASE_REF [PART]` is the gate (PROCESS section 4); CI
runs it in four parts.
`.github/` holds `CODEOWNERS` and two workflows: `gate.yml`, the gate, and
`playbooks.yml`, which validates the playbooks when `.paseo/` changes.

The `Makefile` lists its targets at its top, as follows:

| Target | The Makefile's note |
| --- | --- |
| `make verify` | format, vet, lint, vulnerability scan, tests, golden vector cross-check, the Python tests of the playbooks' scripts |
| `make verify-acceptance IDS="AT-01 AT-02"` | |
| `make verify-repeat BASE=origin/main` | |
| `make verify-judged BASE=origin/main IDS="AT-01 AT-02"` | |
| `make verify-red BASE=origin/main` | new tests fail on base and pass on the branch |
| `make verify-quality BASE=origin/main` | changed lines of Go run by tests; a fuzz target for exported functions taking input. A step of the gate |
| `make verify-mutation BASE=origin/main` | edit the changed functions and require the tests to fail; slow, not a step of the gate |
| `make dev-shell` | a shell inside the image |
| `make dev-image-refresh` | rebuild the image, new vulnerability snapshot |
| `make gate-selftest` | every gate self-test fixture gets its verdict |
| `make demo` | the milestone demonstration, with its output |
| `make unit-check SPEC=... SPEC_COMMIT=... UNIT=...` | test one function's package with the race detector, with coverage of the changed lines (`tools/unitloop`) |
| `make next-unit SPEC=... SPEC_COMMIT=...` | print the first unfinished function of a unit spec |

| Path | What its header says |
| --- | --- |
| `tools/plan.py` | Check the plan, and check a change against the task that claims it (`test_plan.py`, `test_roadmap.py` and `test_bundle_scope.py`: its tests; `test_gate_files.py`: tests of files the gate relies on) |
| `tools/refdecode.py` | Reference decoder for the shared records: cross-checks the golden vectors (`test_refdecode.py`: its tests) |
| `tools/rulecheck/` | Command: mechanizes AGENTS.md rules 3 to 7, and rejects several things that can make the images' build differ from the gate's |
| `tools/verifyred/` | Command: checks that the tests a change adds are red first |
| `tools/quality/` | Command: the two checks of `make verify-quality` (D-28) |
| `tools/mutation/` | Command: the mutation check of `make verify-mutation` (D-29) (`tools/test_mutation_make.py`: tests of the recipe) |
| `scripts/quality-input.py` | Write what a check of `make verify-quality` or `make verify-mutation` judges (`tools/test_quality_input.py`: its tests) |
| `scripts/canary.py` | Inject known bugs into scratch copies of main and require main's `scripts/gate.sh` to reject each one (`tools/test_canary.py`: its tests) |
| `tools/canary/canaries.toml` | The known bugs the canary injects |
| `tools/unitloop/` | Command: the quick check of the unit loop, behind `make unit-check` and `make next-unit` (`tools/test_unit_input.py`: tests of `scripts/unit-input.py` and of those recipes) |
| `scripts/gate.sh` | The gate |
| `scripts/changed-packages.py` | Write the directories of the Go packages a change touches, for `make verify-repeat` (`tools/test_verify_repeat.py`: its tests) |
| `scripts/check-acceptance.py` | Check that every required acceptance test ran and passed |
| `scripts/check-readonly-mounts.py` | Fail unless each given path is a mount point mounted read-only, and so is every mount below it |
| `scripts/check-vulndb-snapshot.py` | Check that the vulnerability database snapshot is well formed and fresh |
| `scripts/dev-image-id.sh` | The toolchain image record; used by the Makefile |
| `scripts/dev-inputs.py` | Print the SHA-256 that identifies a toolchain image build context |
| `scripts/export-base-tests.py` | Write a commit's `tests/acceptance/` into an empty directory, for `make verify-judged` |
| `scripts/export-tree.py` | Write the whole trees of commits to standard output as one tar stream, for `make verify-red` |
| `scripts/gate-selftest.py` | Gate self-test: apply every fixture to a scratch copy and judge the result |
| `scripts/gate-selftest-check.py` | Checks of the gate self-test runner itself |
| `scripts/unit-input.py` | Write the request that `make unit-check` and `make next-unit` hand to `tools/unitloop` |
| `scripts/run-task.sh` | Start one agent on one task in its own worktree, through Paseo |
| `deploy/dev/` | `Containerfile`, the pinned toolchain image; `golangci.yml`; `fetch-vulndb.py`, which fetches a snapshot of the Go vulnerability database |
| `renovate.json` | Renovate configuration |

## Agent workflow (`.paseo/plugins/playbooks/`)

`docs/PROCESS.md` section 12 says how the playbooks fit together. The current
composed playbooks have no recorded run on a Paseo daemon.

| Path | What |
| --- | --- |
| `factory.yaml` | One wave: `harness`, `plan`, `build`, `integrate`. `milestone.yaml` is a hidden earlier name that runs it |
| `harness.yaml` | Validates the playbooks and runs `make gate-selftest` |
| `route_task.yaml` | Reads from the plan which way a task is built, then runs `task` or `task_without_go` |
| `task_without_go.yaml` | One task without Go: one implementation step, then the quality checks, gate, review, approval and delivery |
| `task.yaml` | One task with Go, composed of `spec_tests.yaml`, `units.yaml`, `quality.yaml`, `gate.yaml`, `review.yaml`, a person's approval and `deliver.yaml` |
| `escape_fix.yaml` | One escaped defect: the lower-level test, then the fix |
| `metrics.yaml` | The after-task of `route_task`, `task` and `escape_fix` |
| `canary.yaml` | Runs the canary (`scripts/canary.py`); PROCESS section 12 has no row for it |
| `roles/` | `tests-writer`, `unit-implementer`, `regression-tests-writer`, `implementer`, `reviewer`, `integrator` |
| `scripts/` | The script steps |
| `validate/` | The pinned plugin commit and the program that runs its loader |
| `defaults/main.yaml` | Default provider |
| `tests/` | Tests of the scripts, which `make verify` runs, and `harness.test.ts`, which neither it nor CI runs |
| `toy_*.yaml`, `spike_*.yaml` | Hidden stand-ins for tests |

## Cross-domain device (`clapet/`)

Start at [`clapet/README.md`](../clapet/README.md), which gives the status of
each part.

| Path | What clapet's README or the file calls it |
| --- | --- |
| `clapet/core/` | Core: ring, transfer framing, guard, SHA-256 (freestanding C11) |
| `clapet/sim/` | Linux appliance: every component its own process (`clapet-sim`) |
| `clapet/target/microkit/` | seL4 image (Microkit) |
| `clapet/tools/` | `policyc.py`, the policy compiler, and `sysgen.py` |
| `clapet/policy/` | `example.toml` |
| `clapet/tests/` | `test_core.c`, `test_readonly.c`, `test_egress.c`, `test_ingress.c`, `test_backlog.c`, `test_confine.c`, `test_policyc.py`, `e2e.py`, `model_ring.py`, `sel4_check.py` |
| `clapet/docs/` | `CDS-INTEGRATION.md` (integration contract), `DESIGN.md` (software design), `ASSURANCE.md` (what is and is not guaranteed) |

## Deployment and test environment

| Path | What its README or header calls it |
| --- | --- |
| [`deploy/podman/`](../deploy/podman/README.md) | Single-host appliance: every service and `clapet-sim` as a container of its own, on one machine, with rootless podman. `appliance.py` makes and runs it (with `export` and `open` for a collected package and `control retire`), `demo.py` is the milestone demonstration in containers followed by retry, retire, export and open, `demotool/` is a command for `demo.py`, `KEYS-AND-CONFIG.md` is a design note on keys and configuration, `tests/` holds the Python tests of the definition, which `definition_test.go` runs |
| [`deploy/systemd/`](../deploy/systemd/README.md) | systemd user units of the single-host appliance |
| [`deploy/hosts/`](../deploy/hosts/topology.py) | Roles on several hosts, PROVISIONAL ([MULTIHOST.md](MULTIHOST.md)): `topology.py` loads and validates a topology file, `examples/` holds the single-host default and a three-host example, `certs/` makes development certificates and pins for a topology, `tests/` holds the loader's Python tests, which `definition_test.go` runs |
| [`deploy/systemd/hosts/`](../deploy/systemd/hosts/README.md) | `generate.py` writes one host's systemd user units from a topology; `definition_test.go` runs the Python tests under `tests/` |
| [`deploy/release/`](../deploy/release/README.md) | Versioned service images: `build.py` builds them locally with Docker or Podman and publishes nothing; `definition_test.go` runs the Python tests under `tests/` |
| [`deploy/lab/`](../deploy/lab/README.md) | Lab runner for devices: `runner.py` runs a seeded synthetic workload through the single-host appliance on each device of an inventory and keeps a history per device; `hostlib.py` is the `Host` interface (local or ssh), `device.py`, `inventory.py` and `probe.py` are its parts; `definition_test.go` runs the Python tests under `tests/` |
| [`deploy/virtual/`](../deploy/virtual/README.md) | Local bench: the first slice of the virtual test environment (`bench.py`; its Python tests are in `tests/`) |
| [`deploy/digitalocean/`](../deploy/digitalocean/README.md) | Virtual test environment on DigitalOcean: `up.sh`, `test.sh`, `l4.sh` with `l4/` (`suite.py`, `probe.py`), `down.sh` and the expiry reaper `reaper.py`. `l4.sh` has run from `main` once; the record is not in the repository and it is not L4 evidence ([roadmap](ROADMAP.md)). `definition_test.go` runs the Python tests under `tests/` |
| [`infrastructure/`](../infrastructure/README.md) | OpenTofu for the virtual test environment |
| `config/*.example.yaml` | Seven example files, for CONTROL, SOURCE, the two gateways, the two receivers and promotion; each starts with a comment on what it is, except `source.example.yaml`, which starts with `{` and has none |
