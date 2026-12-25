#!/usr/bin/env bash
# The gate. A change merges only if this exits 0. Agents run it; they do not
# decide the outcome.
#
#   scripts/gate.sh TASK_ID BASE_REF [PART]
#
# Without PART it runs everything. CI runs the parts side by side, on a machine
# each. Together they are the whole gate: each acceptance part does half of the
# 20 repeats (REPEAT in the Makefile).
set -euo pipefail
cd "$(dirname "$0")/.."

task="${1:?usage: gate.sh TASK_ID BASE_REF [PART]}"
base="${2:?usage: gate.sh TASK_ID BASE_REF [PART]}"
part="${3:-}"
case "$part" in
"") steps= ;;
checks) steps="verify verify-judged verify-quality" ;;
acceptance-1 | acceptance-2)
	steps=verify-acceptance
	export REPEAT=10
	;;
repeat) steps=verify-repeat ;;
*)
	echo "gate.sh: no part $part" >&2
	exit 1
	;;
esac

# Every make step below, or only those of the part.
make() {
	case " ${steps:-$1} " in
	*" $1 "*) command make "$@" ;;
	*) echo "gate.sh: $1 is not in part $part" ;;
	esac
}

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
