#!/usr/bin/env bash
# Destroy one run, using the state in its run directory.
PROG=down.sh
# shellcheck source=deploy/digitalocean/lib.sh
. "$(dirname "$0")/lib.sh"

usage() {
	cat <<'EOF'
usage: down.sh --run RUN_ID [--runs-dir DIR]

DIGITALOCEAN_TOKEN must be set in the environment, for the team the run was
made in. The local run directory is removed only after the destroy succeeded and
no droplet of the run is listed. Once started, Ctrl-C does not stop it.
EOF
}

parse_args "--run --runs-dir" "$@"
check_run_id
require_token
check_runs_dir
require_tools "$ENGINE" python3 setsid
[ -d "$RUNS/$RUN_ID" ] ||
	die "no local run $RUN_ID; see status.sh, and reap.sh for droplets without local state"

shield_destroy
if ! do_down "$RUN_ID"; then
	teardown_failed "$RUN_ID"
	exit 1
fi
# Nothing sweeps the run's own tags here: leftovers.py does, when it is run.
inventory_after "$RUN_ID" tolerate || exit 1
