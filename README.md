# secure-transfer-platform (working name)

<img src="docs/assets/icon.svg" alt="Project icon" width="96" height="96">

A data collection, transfer, routing and accountability platform: an
operator authorizes a transfer on one appliance, an appliance with no network
packages it and routes it through the cross-domain device, gateways upload it
to cloud collection points, and signed receipts close the loop.

**Synthetic data only.** Nothing here is accredited or assessed.

## State of this repository

An agent-built implementation in progress. There has been no release: no
version tag and no GitHub release. What `main` holds, as of the last update of
[CHANGELOG.md](CHANGELOG.md):

- **Built, and provisional in many choices:** the six programs of the
  platform (`cmd/control`, `cmd/source`, `cmd/gateway`, `cmd/receiver`,
  `cmd/promotion`, `cmd/transferctl`), their packages, the mutual TLS wrapper,
  and `make demo`, which runs the milestone demonstration on loopback with
  synthetic keys and data. Also built: taking a collected package out of a
  drop (`receiver export`) and opening it offline (`cmd/opener`); nothing is
  called delivered without a valid signed receipt. Role certificates name
  their drop (provisional, not reviewed by a person). The judged tests of
  SOURCE, the gateway, the receiver, promotion and CONTROL fail a run whose
  output holds a whole secret (provisional; how much of a key is enough stays
  open, D-39). How many tasks are done is
  `python3 -I tools/plan.py done`, which counts any commit that carries a
  task id; [docs/ROADMAP.md](docs/ROADMAP.md) says which are really not done.
- **Built, not shown in real use:** the definitions of a single-host
  appliance of containers (its demonstration also exports, opens and compares
  the bytes), and of a test environment on DigitalOcean. `l4.sh` has run
  from `main` once (`bbe30be`, 2026-12-15) with every probe as expected; the
  record is kept on the build host, the probes are provisional and it is not L4
  evidence. AT-20 and AT-21 are unproven.
  The current composed agent playbooks have no recorded run on a Paseo daemon,
  no scheduled canary run is recorded, and no full canary run has been made
  against current `main`. A script builds versioned images locally
  (`deploy/release/`); it has not been run with a real Docker, and no image is
  published.
- **Specified only:** the L4 and L6 behaviours (AT-20, AT-21, AT-23, AT-24),
  which have no test; and the designs in `docs/requests/`.
- **Not here:** a physical diode, accreditation, printer and scanner
  integration, separate appliances (a topology loader, certificates, a per-host
  appliance and units are built and have run on temporary servers only, with
  synthetic data). Hybrid
  post-quantum recipients (D-19) are the chosen direction and
  no program uses them: X25519 is what runs. `internal/crypto/samples` holds
  examples only. Cryptographic code written by agents has not been reviewed by
  a person.
- **Not merged:** open pull requests are not on `main`. `gh pr list` shows
  them.

[docs/CODEMAP.md](docs/CODEMAP.md) shows what is where;
[docs/ROADMAP.md](docs/ROADMAP.md) says what is planned, open and unproven.

| What | Where |
| --- | --- |
| Change log | [CHANGELOG.md](CHANGELOG.md) |
| Roadmap: planned, open, unproven | [docs/ROADMAP.md](docs/ROADMAP.md) |
| Code map | [docs/CODEMAP.md](docs/CODEMAP.md) |
| Integrated architecture | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| Cross-domain integration | [docs/CDS-INTEGRATION.md](docs/CDS-INTEGRATION.md) |
| Record encoding and verification | [docs/PROTOCOL.md](docs/PROTOCOL.md), [schemas/](schemas/) |
| Acceptance test interface | [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md) |
| Threat model | [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) |
| Decisions: decided, provisional, open | [docs/DECISIONS.md](docs/DECISIONS.md), [docs/adr/](docs/adr/README.md) |
| Requests for a person | [docs/requests/](docs/requests/) |
| The owner's handoff, a source of requirements | [docs/HANDOFF.md](docs/HANDOFF.md) |
| How agents build this | [docs/PROCESS.md](docs/PROCESS.md) |
| Rules for agents | [AGENTS.md](AGENTS.md) |
| Clapet, the software cross-domain device | [clapet/README.md](clapet/README.md) |
| Single-host appliance | [deploy/podman/](deploy/podman/README.md), [deploy/systemd/](deploy/systemd/README.md) |
| Test environment definitions | [local bench](deploy/virtual/README.md), [DigitalOcean](deploy/digitalocean/README.md) |
| Hardware | [hardware/BOM.md](hardware/BOM.md) |
| Acceptance matrix | [acceptance/matrix.toml](acceptance/matrix.toml) |
| Tasks | [tasks/tasks.toml](tasks/tasks.toml) |
| Paseo playbooks that run the workflow | [.paseo/plugins/playbooks/](.paseo/plugins/playbooks/) |

Since 2026-12-24 (#176 on) all GitHub work on this repository is done from the
owner's account; no separate account for agents is in use. An account cannot approve its
own pull request, so the code-owner approval that branch protection asks for is
not given: a pull request is merged with the administrator override, on the
owner's instruction, after CI passes and an agent that did not write the change
has reviewed it. That is not a person's review.

## Try the machinery

```sh
python3 tools/plan.py check                      # the plan is consistent
python3 tools/plan.py ready --git                # tasks whose dependencies are done, read from commit subjects on origin/main
python3 tools/plan.py prompt T-030               # the brief an agent receives
make verify                                      # format, vet, lint, vulnerability scan, tests; needs podman or docker
make demo                                        # the milestone demonstration, with its output
python3 -I -B deploy/podman/demo.py              # the same, in containers, then export and open; needs rootless podman 5
```

`make verify` and both demonstrations run `clapet-sim`, which needs Linux 5.19
or later with Landlock switched on, and a container engine that does not block
it.

What a person still does is in [docs/PROCESS.md](docs/PROCESS.md), section 14.

The cross-domain device is clapet, in `clapet/`. It is software.

## License

AGPL-3.0-or-later (D-25). The text of the license is in [LICENSE](LICENSE).
The third-party notices for the appliance images are in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md); no person has reviewed them.
