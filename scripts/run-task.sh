#!/usr/bin/env bash
# Start one agent on one task in its own worktree, through Paseo.
#
#   scripts/run-task.sh T-020
#   PROVIDER=codex/<model> scripts/run-task.sh T-020
#
# The command form follows the Paseo README (paseo run --provider ... --worktree ...).
# Check it against your installed version before relying on it.
set -euo pipefail
cd "$(dirname "$0")/.."

task="${1:?usage: run-task.sh TASK_ID}"
provider="${PROVIDER:?set PROVIDER to a Paseo provider, for example claude/<model> or codex/<model>}"

python3 -I tools/plan.py check >/dev/null
brief="$(python3 -I tools/plan.py prompt "$task")"

exec paseo run --provider "$provider" --worktree "task-${task}" "$brief"
