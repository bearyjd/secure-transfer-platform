#!/usr/bin/env bash
# The scheduled soak and fault-injection run (README.md).
#
#   tests/soak/run.sh <report directory> [rounds] [seed]
#
# It runs the suite of this checkout in the pinned toolchain image, without a
# network, with a small tmpfs of its own for the full disk faults, and writes
# the report and the log into the directory given. It exits 0 only if the run
# ended with the verdict PASS: anything else, a run that was cut short
# included, is a failure.
set -euo pipefail

usage="usage: tests/soak/run.sh <report directory> [rounds] [seed]"
out="${1:?$usage}"
rounds="${2:-500}"
seed="${3:-1}"
[[ $# -le 3 && "$rounds" =~ ^[1-9][0-9]{0,5}$ && "$seed" =~ ^[0-9]{1,18}$ ]] || { echo "$usage" >&2; exit 2; }
mkdir -p -- "$out"
out="$(cd -- "$out" && pwd -P)"
# The container engine relabels the directory for the container where the host
# enforces SELinux, which must never happen to these.
[[ "$out" != / && "$out" != "$(cd -- "$HOME" && pwd -P)" ]] || {
	echo "give the report a directory of its own" >&2
	exit 2
}
[[ "$out" != *:* ]] || { echo "the report directory's path may not hold a colon" >&2; exit 2; }
cd "$(dirname "$0")/../.."

# The Makefile's own steps build the image and download the modules go.sum
# lists; they alone use the network.
make dev-deps

engine="${ENGINE:-$(command -v podman || command -v docker)}"
cache="${DEV_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/stp-dev}"
inputs="$(python3 -I scripts/dev-inputs.py deploy/dev)"
image="$(bash scripts/dev-image-id.sh check "$engine" "$cache/image-$inputs.id" "$inputs")"
if [[ "$(basename "$engine")" == podman ]]; then
	user=(--userns=keep-id)
else
	user=(--user "$(id -u):$(id -g)")
fi

name="soak-$(date -u +%Y%m%dT%H%M%SZ)-seed$seed"
# go test's own limit, so that a run that hangs ends and is seen to have failed.
limit="${SOAK_TIMEOUT:-12h}"

# As the gate's checks run (Makefile, DEV_CHECK), plus the two mounts of the
# soak: the report, and the file system the full disk faults fill. And with
# --init: the suite kills process groups, and without a first process that reaps
# what they orphan, the dead pile up until the container can start no more.
status=0
"$engine" run --rm --init --network=none "${user[@]}" \
	-v "$PWD:/src:ro,z" -w /src -e "STP_DEV_INPUTS=$inputs" \
	-v "$cache/mod:/go/pkg/mod:ro,z" -v "$out:/soak-report:rw,z" \
	--tmpfs /cache:rw,exec,mode=1777 --tmpfs /soak-disk:rw,size=64m,mode=1777 \
	-e GOPROXY=off -e GOTOOLCHAIN=local "$image" \
	go test -race -count=1 -v -timeout "$limit" -run '^TestSoak$' ./tests/soak \
	-args -soak.scheduled -soak.disk=/soak-disk "-soak.rounds=$rounds" "-soak.seed=$seed" \
	"-soak.report=/soak-report/$name.jsonl" >"$out/$name.log" 2>&1 || status=$?

report="$out/$name.jsonl"
summary=""
if [[ -f "$report" ]]; then summary="$(tail -n 1 -- "$report")"; fi
echo "soak: report $report"
echo "soak: log    $out/$name.log"
echo "soak: ${summary:-no summary: the run did not end}"
if [[ "$status" -ne 0 || "$summary" != '{"kind":"summary","verdict":"PASS",'* ]]; then
	echo "soak: FAIL (go test exited $status)" >&2
	exit 1
fi
echo "soak: PASS"
