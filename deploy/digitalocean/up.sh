#!/usr/bin/env bash
# Create one run of the virtual test environment. Costs money until destroyed.
PROG=up.sh
# shellcheck source=deploy/digitalocean/lib.sh
. "$(dirname "$0")/lib.sh"

usage() {
	cat <<'EOF'
usage: up.sh --ttl DURATION --operator-cidr A.B.C.D/32 --expected-default-vpc ID
             --confirm-create [--environment NAME] [--region SLUG]
             [--expected-droplets N] [--runs-dir DIR]

  --ttl              15m to 8h: after this the reaper may delete the droplets
  --operator-cidr    the only IPv4 range allowed to reach SSH (/24 to /32)
  --expected-default-vpc
                     required: the id of the default VPC of the region in the
                     team made for this; refused if the token sees another
  --confirm-create   required: this creates billed resources
  --expected-droplets  droplets the account may hold before the run (default 0)
  --runs-dir         where runs are kept: outside every checkout. Default: none
                     that is accepted, so give it

DIGITALOCEAN_TOKEN must be set in the environment. If creation fails part way,
whatever was created is destroyed again.
EOF
}

parse_args "--ttl --operator-cidr --confirm-create --environment --region --expected-default-vpc --expected-droplets --runs-dir" "$@"
check_create
new_run_id
teardown_on_exit keep-on-success
do_up
log "test it:    deploy/digitalocean/test.sh --run $RUN_ID"
log "destroy it: deploy/digitalocean/down.sh --run $RUN_ID"
