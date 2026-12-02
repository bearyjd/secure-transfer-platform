#!/usr/bin/env bash
# Show local runs, and the droplets of an environment. Changes nothing.
PROG=status.sh
# shellcheck source=deploy/digitalocean/lib.sh
. "$(dirname "$0")/lib.sh"

usage() {
	cat <<'EOF'
usage: status.sh [--environment NAME] [--runs-dir DIR]

Lists the local run directories, then asks DigitalOcean (read only) for the
environment's droplets. Without DIGITALOCEAN_TOKEN only the local part is
shown, and the exit status says the rest was not done.
EOF
}

parse_args "--environment --runs-dir" "$@"
check_environment

log "local runs in $RUNS:"
found=0
for meta in "$RUNS"/*/meta; do
	[ -f "$meta" ] || continue
	found=1
	dir=$(dirname "$meta")
	if [ -e "$dir/bench_ip" ]; then
		state="addresses known, bench $(cat -- "$dir/bench_ip")"
	elif [ -e "$dir/apply-started" ]; then
		state="creation started, not finished: destroy it with down.sh"
	else
		state="nothing created"
	fi
	echo "  $(basename "$dir"): $(tr '\n' ' ' <"$meta")- $state"
done
[ "$found" -eq 1 ] || echo "  (none)"

require_token
require_tools python3
python3 -I "$DO_DIR/reaper.py" --environment "$ENVIRONMENT"
