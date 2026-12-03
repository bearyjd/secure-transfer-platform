# secure-transfer-platform (working name)

A data collection, transfer, routing and accountability platform: an
operator authorizes a transfer on one appliance, an isolated appliance
packages and routes it across a one-way device, gateways deliver it to cloud
collection points, and signed receipts close the loop.

**Synthetic data only.** Nothing here is accredited or assessed.

## State of this repository

An agent-built implementation in progress. It holds the plan, the contracts,
the machinery that judges the work, clapet, a local test bench and the
cryptographic wrappers (`internal/crypto`). There are no platform services
yet. [docs/CODEMAP.md](docs/CODEMAP.md) shows what is where.

| What | Where |
| --- | --- |
| Code map | [docs/CODEMAP.md](docs/CODEMAP.md) |
| Integrated architecture | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| Cross-domain integration | [docs/CDS-INTEGRATION.md](docs/CDS-INTEGRATION.md) |
| Record encoding and verification | [docs/PROTOCOL.md](docs/PROTOCOL.md), [schemas/](schemas/) |
| Acceptance test interface | [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md) |
| Threat model | [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) |
| Decisions: decided, provisional, open | [docs/DECISIONS.md](docs/DECISIONS.md) |
| How agents build this | [docs/PROCESS.md](docs/PROCESS.md) |
| Rules for agents | [AGENTS.md](AGENTS.md) |
| Test environment | [local bench](deploy/virtual/README.md), [DigitalOcean](deploy/digitalocean/README.md) |
| Hardware | [hardware/BOM.md](hardware/BOM.md) |
| Acceptance ids, 30 | [acceptance/matrix.toml](acceptance/matrix.toml) |
| Tasks | [tasks/tasks.toml](tasks/tasks.toml) |
| Paseo playbooks that run the workflow | [.paseo/plugins/playbooks/](.paseo/plugins/playbooks/) |

## Try the machinery

```sh
python3 tools/plan.py check                      # the plan is consistent
python3 tools/plan.py ready --git                # tasks whose dependencies are on origin/main
python3 tools/plan.py prompt T-030               # the brief an agent receives
make verify                                      # the gate's checks; needs podman or docker
```

`ready --git` does not know about open pull requests: a task it lists may
already have one.

## Next

1. A person reviews `docs/DECISIONS.md` and `docs/requests/`.
2. The remaining tests tasks write failing acceptance tests.
3. Implementation tasks turn them green.

No cloud (L4) run has been made, so AT-20 and AT-21 are unproven.

The cross-domain device is clapet, in `clapet/`.
