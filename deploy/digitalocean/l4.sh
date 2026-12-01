#!/usr/bin/env bash
# Create a run, deploy the platform on its three hosts, run the L4 probes and
# destroy it all again. Costs money until destroyed.
PROG=l4.sh
# shellcheck source=deploy/digitalocean/lib.sh
. "$(dirname "$0")/lib.sh"

usage() {
	cat <<'EOF'
usage: l4.sh --ttl DURATION --operator-cidr A.B.C.D/32 --confirm-create
             [--environment NAME] [--region SLUG]

Takes the options of up.sh and DIGITALOCEAN_TOKEN in the environment. The run is
destroyed whether it was created, deployed and probed successfully or not, and
what is still listed of it is then looked for. There is no option to keep it up.

Exit status 0 means every probe was as expected and nothing of the run is
listed afterwards. It does not mark AT-20 or AT-21 as passing.
EOF
}

# The offline tests put a stand-in here.
L4_SUITE=${STP_VTEST_L4_SUITE:-$DO_DIR/l4/suite.py}

parse_args "--ttl --operator-cidr --confirm-create --environment --region" "$@"
check_create
# deploy/podman needs podman 5, which Ubuntu 24.04 does not package.
IMAGE=debian-13-x64
new_run_id
AFTER_DOWN=sweep_leftovers
teardown_on_exit
do_up
for node in high-drop low-drop; do
	wait_for_ssh "$RUNS/$RUN_ID" "$node" root
done
log "deploying and probing"
status=0
# The suite reaches the hosts by SSH alone: it is not given the cloud token.
env -u DIGITALOCEAN_TOKEN python3 -I -B "$L4_SUITE" "$RUNS/$RUN_ID" "$REPO" 2>&1 | keep || status=${PIPESTATUS[0]}
[ "$status" -eq 0 ] || err "the L4 run FAILED (exit $status)"
exit "$status"
