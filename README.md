# secure-transfer-platform (working name)

A data collection, transfer, routing and accountability platform: an
operator authorizes a transfer on one appliance, an isolated appliance
packages and routes it across a one-way device, gateways deliver it to cloud
collection points, and signed receipts close the loop.

**Synthetic data only.** Nothing here is accredited or assessed.

## State of this repository

This is the starting point for an agent-built implementation. It contains
the plan and the machinery that judges the work, and no service code yet.

| What | Where |
| --- | --- |
| Integrated architecture | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| Cross-domain integration | [docs/CDS-INTEGRATION.md](docs/CDS-INTEGRATION.md) |
| Decisions: decided, provisional, open | [docs/DECISIONS.md](docs/DECISIONS.md) |
| How agents build this | [docs/PROCESS.md](docs/PROCESS.md) |
| Rules for agents | [AGENTS.md](AGENTS.md) |
| Hardware | [hardware/BOM.md](hardware/BOM.md) |
| Acceptance tests, 25 | [acceptance/matrix.toml](acceptance/matrix.toml) |
| Tasks, 18, to the first milestone | [tasks/tasks.toml](tasks/tasks.toml) |
| Paseo playbooks that run the workflow | [.paseo/plugins/playbooks/](.paseo/plugins/playbooks/) |

## Try the machinery

```sh
python3 tools/plan.py check                      # the plan is consistent
DONE= python3 tools/plan.py ready                # tasks that can start now
python3 tools/plan.py prompt T-030               # the brief an agent receives
```

## First steps

1. A person reviews `docs/DECISIONS.md` and the acceptance matrix.
2. The lead agent does T-001, T-002 and T-003. A person approves each.
3. The tests task T-040 writes the failing acceptance tests.
4. Implementation tasks run in parallel from there.

The cross-domain device is clapet, in `clapet/`.
