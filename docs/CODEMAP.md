# Code map

Where things are on `main`, as of 2026-12-03 (commit `84854d1`). It describes
what exists; it decides nothing. Where it disagrees with a contract
(ARCHITECTURE, PROTOCOL, ACCEPTANCE, PROCESS, `tasks/tasks.toml`), the
contract wins. Work in open pull requests is not listed.

## At a glance

| Area | State |
| --- | --- |
| Contracts: schemas, vectors, acceptance interface | Written |
| Gate and its self-test | Written |
| Cross-domain device (clapet) | Simulator and seL4 target sources; see `clapet/docs/ASSURANCE.md` |
| Platform code | `internal/crypto` only |
| Platform services (`cmd/`) | None yet |
| CDS adapter (`integration/cds/`) | None yet |
| Acceptance tests | AT-01 to 05, 09, 11 to 19, 25 and 27 to 30; they need programs that do not exist yet |
| End-to-end demo (`tests/end-to-end/`) | None yet, so `make demo` fails |
| Test environment | Local bench written; no live cloud run has been made |

## Contracts

| Path | What |
| --- | --- |
| `docs/ARCHITECTURE.md` | Roles, data paths, trust boundaries |
| `docs/PROTOCOL.md` | The ten records: encoding, signing, verification order, error codes |
| `docs/ACCEPTANCE.md` | What acceptance tests may call, program by program |
| `docs/CDS-INTEGRATION.md` | The CDS spool contract |
| `docs/DECISIONS.md`, `docs/adr/` | Decision register and records for provisional defaults |
| `docs/THREAT-MODEL.md` | Threats |
| `schemas/*.cddl` | One schema per record, plus `common` and `sealed` |
| `tests/fixtures/vectors/` | Golden vectors and their `generate.py` |
| `acceptance/matrix.toml` | Acceptance ids |
| `acceptance/passing.txt` | Ratchet file (empty; see PROCESS section 5) |
| `tasks/tasks.toml` | Task graph, task paths, protected paths |

## Go code

Module `github.com/bearyjd/secure-transfer-platform`. One direct dependency,
`filippo.io/age`.

### `internal/crypto`

The only place services reach cryptography. Wraps the standard library and
`age`; implements no primitive.

| File | Entry points |
| --- | --- |
| `crypto.go` | Package rules, parser ceiling |
| `digest.go` | `Sum`, `CheckDigest`, `KeyIDOf` |
| `sign.go` | `NewSigningKey`, `GenerateSigningKey`, `NewVerifyKey` (Ed25519) |
| `encrypt.go` | `NewRecipient`, `GenerateIdentity`, `ParseIdentity`, `Encrypt`, `Decrypt` (age, X25519) |

Its tests include golden vectors (`testdata/`), fuzz tests and checks that
keys are not printed.

## Acceptance tests (`tests/acceptance/`)

They build the program under test, run it and judge it from outside.

| Path | What |
| --- | --- |
| `at*_test.go` | `Test_AT_NN`, one per id |
| `self*_test.go` | Self-tests: each body against fake programs |
| `authz`, `cds`, `gateway`, `receiver`, `promotion`, `control`, `network` `_test.go` | Shared bodies and helpers by program kind |
| `judge/` | Runs programs under the common rules |
| `records/` | Writes the shared records |
| `contract/` | Record encoding for the tests, checked against golden vectors |
| `netkit/` | Test certificates, clients and servers |
| `cdssim/` | Builds and runs the real `clapet-sim` |
| `fake/` | Fake programs: `authz`, `cds`, `gateway`, `receiver`, `promotion`, `control`, `probe`; `kit/` is shared code |
| `unnamed/` | Helper package |

## Gate

`scripts/gate.sh TASK BASE` is the entry point; CI runs it from
`.github/workflows/gate.yml`. Order and rules: PROCESS section 4.

| Path | What |
| --- | --- |
| `Makefile` | `verify`, `verify-acceptance`, `verify-repeat`, `verify-judged`, `verify-red`, `gate-selftest`, `demo`, `dev-shell` |
| `tools/plan.py` | Plan checks, task paths, ready tasks, task briefs (`test_plan.py` tests it) |
| `tools/rulecheck/` | AGENTS.md rules 3 to 7 as checks |
| `tools/verifyred/` | New tests must fail on base and pass on the branch |
| `scripts/check-*.py` | Acceptance results, read-only mounts, vulnerability snapshot age |
| `scripts/export-*.py` | Trees taken from git objects for the judged and red-first steps |
| `scripts/dev-*` | Toolchain image identity |
| `scripts/gate-selftest*.py` | Runs the fixtures and checks the runner |
| `scripts/run-task.sh` | Starts one agent on one task without the plugin |
| `tests/gate-selftest/` | Fixtures: `cases.toml` and `patches/` |
| `deploy/dev/` | Pinned toolchain image, lint config, vulnerability database fetch |

`make verify` also runs clapet's tests.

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

## Test environment

| Path | What |
| --- | --- |
| [`deploy/virtual/`](../deploy/virtual/README.md) | Local bench: `clapet-sim` and stand-in appliance containers |
| [`deploy/digitalocean/`](../deploy/digitalocean/README.md) | Create, test, destroy and reap scripts |
| [`infrastructure/`](../infrastructure/README.md) | OpenTofu definition |

The gate does not run the tests of any of these three.

## Other

- `docs/HANDOFF.md`: master engineering handoff.
- `docs/requests/`: what blocked or was left provisional, by task.
- `hardware/BOM.md`: hardware list.
- `renovate.json`: dependency updates, Go modules only.
