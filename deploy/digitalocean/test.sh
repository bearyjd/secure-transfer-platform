#!/usr/bin/env bash
# Run the bench on the bench host, from the committed tree.
PROG=test.sh
# shellcheck source=deploy/digitalocean/lib.sh
. "$(dirname "$0")/lib.sh"

usage() {
	cat <<'EOF'
usage: test.sh --run RUN_ID [--runs-dir DIR]
       test.sh --one-shot --ttl DURATION --operator-cidr A.B.C.D/32
               --expected-default-vpc ID --confirm-create
               [--environment NAME] [--region SLUG] [--expected-droplets N]
               [--runs-dir DIR]

--run tests a run made by up.sh and leaves it up.
--one-shot creates a run, tests it and destroys it, whether the creation or
the test failed or not. It takes the same options as up.sh.
EOF
}

parse_args "--run --one-shot --ttl --operator-cidr --confirm-create --environment --region --expected-default-vpc --expected-droplets --runs-dir" "$@"

if [ "$ONE_SHOT" -eq 1 ]; then
	[ -z "$RUN_ID" ] || die "refusing: --one-shot and --run do not go together"
	check_create
	new_run_id
	teardown_on_exit
	do_up
	do_test "$RUN_ID"
else
	if [ -n "$TTL$CIDR" ] || [ "$CONFIRM" -eq 1 ]; then
		die "refusing: the creation options need --one-shot"
	fi
	check_run_id
	check_runs_dir
	require_tools ssh git
	do_test "$RUN_ID"
fi
