# secure-transfer-platform (working name)

A data collection, transfer, routing and accountability platform: an
operator authorizes a transfer on one appliance, an appliance with no network
packages it and routes it through the cross-domain device, gateways upload it
to cloud collection points, and signed receipts close the loop.

**Synthetic data only.** Nothing here is accredited or assessed.

## State of this repository

An agent-built implementation in progress. It holds the plan, the contracts,
the machinery that judges the work, clapet, the platform's programs
(`cmd/`), a single-host appliance of containers and a test environment.
Much of it is provisional, and the cryptographic code still needs a
person's review. [docs/CODEMAP.md](docs/CODEMAP.md) shows what is where.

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
| Single-host appliance | [deploy/podman/](deploy/podman/README.md), [deploy/systemd/](deploy/systemd/README.md) |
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
make verify                                      # the gate's verify step (format, vet, lint, vulnerability scan, tests); needs podman or docker
make demo                                        # the milestone demonstration, on loopback
```

`ready --git` does not know about open pull requests: a task it lists may
already have one.

## Next

1. A person reviews `docs/DECISIONS.md`, `docs/requests/` and the
   cryptographic code.
2. `acceptance/passing.txt` is empty, because no step calls
   `tools/plan.py promote`. The gate still requires acceptance tests: the
   ids of every merged task, 26 today (`docs/PROCESS.md` section 5;
   `python3 tools/plan.py required TASK` prints them).
3. `python3 tools/plan.py ready --git` lists the tasks that can start.

`main` records no run of `deploy/digitalocean/l4.sh` against a cloud, and
AT-20 and AT-21 are unproven.

The cross-domain device is clapet, in `clapet/`.
