#!/usr/bin/env bash
# The gate. A change merges only if this exits 0. Agents run it; they do not
# decide the outcome.
#
#   scripts/gate.sh TASK_ID BASE_REF
set -euo pipefail
cd "$(dirname "$0")/.."

task="${1:?usage: gate.sh TASK_ID BASE_REF}"
base="${2:?usage: gate.sh TASK_ID BASE_REF}"

echo "== plan is consistent"
python3 -I tools/plan.py check

echo "== change stays inside the task"
python3 -I tools/plan.py changes "$task" "$base"

echo "== verify"
make verify

echo "== tests the change is judged by keep every failing check they had at base"
judged="$(python3 -I tools/plan.py required "$task")"
make verify-judged BASE="$base" IDS="$judged"

echo "== quality: changed lines of Go run by tests (D-28), fuzz targets for exported functions that take input"
make verify-quality BASE="$base"

echo "== acceptance tests that must pass: everything already passing, plus this task's own"
ids="$(python3 -I tools/plan.py required "$task")"
make verify-acceptance IDS="$ids"

echo "== repeat changed tests to catch flakes"
make verify-repeat BASE="$base"

echo "gate: PASS $task"
