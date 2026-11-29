#!/usr/bin/env bash
# Delete expired droplets of an environment. Dry run unless --apply.
PROG=reap.sh
# shellcheck source=deploy/digitalocean/lib.sh
. "$(dirname "$0")/lib.sh"

usage() {
	cat <<'EOF'
usage: reap.sh [--environment NAME] [--apply]

Without --apply nothing is deleted. DIGITALOCEAN_TOKEN must be set in the
environment. Only droplets are removed; see README.md for what stays behind.
EOF
}

parse_args "--environment --apply" "$@"
check_environment
require_token
require_tools python3

args=(--environment "$ENVIRONMENT")
[ "$APPLY" -eq 0 ] || args+=(--apply)
exec python3 -I "$DO_DIR/reaper.py" "${args[@]}"
