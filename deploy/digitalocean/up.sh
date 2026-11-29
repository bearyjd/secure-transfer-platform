#!/usr/bin/env bash
# Create one run of the virtual test environment. Costs money until destroyed.
PROG=up.sh
# shellcheck source=deploy/digitalocean/lib.sh
. "$(dirname "$0")/lib.sh"

usage() {
	cat <<'EOF'
usage: up.sh --ttl DURATION --operator-cidr A.B.C.D/32 --confirm-create
             [--environment NAME] [--region SLUG]

  --ttl              15m to 8h: after this the reaper may delete the droplets
  --operator-cidr    the only IPv4 range allowed to reach SSH (/24 to /32)
  --confirm-create   required: this creates billed resources

DIGITALOCEAN_TOKEN must be set in the environment. If creation fails part way,
whatever was created is destroyed again.
EOF
}

parse_args "--ttl --operator-cidr --confirm-create --environment --region" "$@"
check_create
new_run_id
teardown_on_exit keep-on-success
do_up
log "test it:    deploy/digitalocean/test.sh --run $RUN_ID"
log "destroy it: deploy/digitalocean/down.sh --run $RUN_ID"
