#!/usr/bin/env bash
# Create a run, deploy the platform on its three hosts, run the L4 probes and
# destroy it all again. Costs money until destroyed.
PROG=l4.sh
# shellcheck source=deploy/digitalocean/lib.sh
. "$(dirname "$0")/lib.sh"

usage() {
	cat <<'EOF'
usage: l4.sh --ttl DURATION --operator-cidr A.B.C.D/32 --expected-default-vpc ID
             --runs-dir DIR --confirm-create
             [--environment NAME] [--region SLUG] [--expected-droplets N]

Takes the options of up.sh and DIGITALOCEAN_TOKEN in the environment. The run is
destroyed whether it was created, deployed and probed successfully or not, and
what is still listed of it is then looked for. There is no option to keep it up.

The cost and the commit that will be deployed are printed before anything is
asked of you; exactly that commit is deployed, and a working tree with
uncommitted changes is refused. Before anything is created the account is listed (droplets, VPCs,
firewalls, SSH keys, tags) and the run is refused unless the token sees the
expected default VPC and nothing of any other run; after the destroy it is
listed again, and any difference is reported and fails the run. Both lists are
kept beside the run's log. The suite is stopped ten minutes before the expiry,
and the run is destroyed then. The shortest --ttl is 30m. With a real token no
STP_VTEST_* variable may be set.

Exit status 0 means every probe was as expected and nothing of the run is
listed afterwards. It does not mark AT-20 or AT-21 as passing.
EOF
}

# The offline tests put a stand-in here.
L4_SUITE=${STP_VTEST_L4_SUITE:-$DO_DIR/l4/suite.py}

parse_args "--ttl --operator-cidr --confirm-create --environment --region --expected-default-vpc --expected-droplets --runs-dir" "$@"
STARTED=$(date +%s)
# Kept for the destroy and the look at the account afterwards.
SUITE_MARGIN_SECONDS=600
MIN_TTL_SECONDS=$((30 * 60))
PRINT_COMMIT=1
PLAN_EXTRA="the suite is stopped $((SUITE_MARGIN_SECONDS / 60)) minutes before the expiry, and the run destroyed"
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
# A step that never ends must not keep the servers: the suite has until the
# expiry less a margin. The hook is for the offline tests.
remaining=$((STARTED + TTL_SECONDS - SUITE_MARGIN_SECONDS - $(date +%s)))
if [ -n "${STP_VTEST_L4_DEADLINE:-}" ]; then
	[[ $STP_VTEST_L4_DEADLINE =~ ^[0-9]{1,6}$ ]] || die "STP_VTEST_L4_DEADLINE is not a number of seconds"
	remaining=$STP_VTEST_L4_DEADLINE
fi
if [ "$remaining" -le 0 ]; then
	err "the deadline was reached before the suite could start"
	status=124
else
	log "the suite has $remaining seconds before its deadline"
	# The suite reaches the hosts by SSH alone: it is not given the cloud token.
	env -u DIGITALOCEAN_TOKEN python3 -I -B "$DO_DIR/deadline.py" --kill-after 30 "$remaining" -- \
		python3 -I -B "$L4_SUITE" "$RUNS/$RUN_ID" "$REPO" "${COMMIT:-unknown}" 2>&1 | keep || status=${PIPESTATUS[0]}
fi
if [ "$status" -eq 124 ]; then
	err "the DEADLINE was reached and the suite was stopped; the run is destroyed next"
elif [ "$status" -ne 0 ]; then
	err "the L4 run FAILED (exit $status)"
fi
exit "$status"
