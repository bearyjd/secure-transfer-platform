# shellcheck shell=bash
# Shared by up.sh, test.sh, down.sh, status.sh and reap.sh. Sourced, not run.
# The caller sets PROG and defines usage().
#
# Functions that remove things (do_down) check every step themselves, because
# they are called where `set -e` does not apply.

set +x # never trace: the token is in the environment
set -euo pipefail
umask 077

DO_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$DO_DIR/../.." && pwd)
INFRA=$REPO/infrastructure
ENGINE=${ENGINE:-podman}
# One directory per run: OpenTofu state and the run's keys. Gitignored.
RUNS=${STP_VTEST_RUNS:-$DO_DIR/.runs}
# Asks DigitalOcean whose token this is. The offline tests put a stand-in here.
ACCOUNT_CHECK=${STP_VTEST_ACCOUNT_CHECK:-$DO_DIR/account.py}
# Looks for what is left of a destroyed run. Likewise replaced by the tests.
LEFTOVERS=${STP_VTEST_LEFTOVERS:-$DO_DIR/leftovers.py}
# Lists the account before a run and after it. Likewise replaced by the tests.
INVENTORY=${STP_VTEST_INVENTORY:-$DO_DIR/inventory.py}
# A token that starts like this is one the tests made up. Any other is real, and
# then no STP_VTEST_* variable may be set: a live run uses the real thing only.
TEST_TOKEN_PREFIX=fake-token-for-offline-tests-

# shellcheck source=infrastructure/tofu-image.env
. "$INFRA/tofu-image.env"

MIN_TTL_SECONDS=$((15 * 60))
# Keep equal to local.max_ttl in infrastructure/opentofu/main.tf.
MAX_TTL_SECONDS=$((8 * 3600))
BOOT_DEADLINE_SECONDS=${STP_VTEST_BOOT_DEADLINE:-600}
# List prices in USD per month for the sizes in infrastructure/opentofu/main.tf.
# DigitalOcean caps a month at 672 billed hours, which gives the hourly price.
BENCH_MONTHLY=96
DROP_MONTHLY=24

CONFIRM=0
ONE_SHOT=0
APPLY=0
TTL=
TTL_SECONDS=0
CIDR=
ENVIRONMENT=stp-vtest
# The droplets' image; empty leaves the definition's default.
IMAGE=
# A function to run after the automatic destroy of a run that was applied, given
# the account's VPC id and the run's expiry.
AFTER_DOWN=
REGION=nyc3
# The id of the region's default VPC, which the owner states. A token that sees
# another one, or none, is not the team this run is for.
EXPECTED_VPC=
# How many droplets the account may hold before the run: none in a dedicated team.
EXPECTED_DROPLETS=0
# Set by a script that deploys the committed tree: it prints the commit first.
PRINT_COMMIT=0
# One more line for the plan printed before anything is asked of the owner.
PLAN_EXTRA=
RUN_ID=
# Set once this process has made the run's directory. Only then may its exit
# destroy the run: a directory it found there is another's.
OWNS_RUN=0
# Set to put the container engine in a session of its own, out of reach of the
# terminal's signals: while creating and while destroying.
DETACH=()
# Set once a run exists: what the scripts and OpenTofu say is kept there too,
# because the terminal or pipe may be gone just when it matters.
RUN_LOG=

# To the run's log, then to the caller. A message that cannot be written must
# never stop what is being done.
say() {
	[ -z "$RUN_LOG" ] || { echo "$PROG: $*" >>"$RUN_LOG"; } 2>/dev/null || true
	echo "$PROG: $*" 2>/dev/null || true
}
log() { say "$*"; }
err() { say "$*" >&2; }
die() {
	err "$*"
	exit 2
}

# parse_args "ALLOWED FLAGS" "$@"
parse_args() {
	local allowed=" $1 " flag
	shift
	while [ $# -gt 0 ]; do
		flag=$1
		case $flag in
		-h | --help)
			usage
			exit 0
			;;
		esac
		if [[ ! $flag =~ ^--[a-z-]+$ ]] || [[ $allowed != *" $flag "* ]]; then
			# Show only what looks like a flag: never echo a stray value,
			# which could be a pasted secret.
			[[ $flag =~ ^--[a-z-]+$ ]] || flag="(not a flag)"
			die "unknown argument $flag; see --help"
		fi
		# shellcheck disable=SC2034 # read by the scripts that source this
		case $flag in
		--confirm-create) CONFIRM=1 ;;
		--one-shot) ONE_SHOT=1 ;;
		--apply) APPLY=1 ;;
		*)
			[ $# -ge 2 ] || die "$flag needs a value"
			case $flag in
			--ttl) TTL=$2 ;;
			--operator-cidr) CIDR=$2 ;;
			--environment) ENVIRONMENT=$2 ;;
			--region) REGION=$2 ;;
			--run) RUN_ID=$2 ;;
			--expected-default-vpc) EXPECTED_VPC=$2 ;;
			--expected-droplets) EXPECTED_DROPLETS=$2 ;;
			--runs-dir) RUNS=$2 ;;
			*) die "unknown argument $flag" ;;
			esac
			shift
			;;
		esac
		shift
	done
}

require_tools() {
	local tool
	for tool in "$@"; do
		command -v "$tool" >/dev/null 2>&1 || die "required program not found: $tool"
	done
}

# Whether there is a token that is not one of the tests'.
token_is_real() {
	[ -n "${DIGITALOCEAN_TOKEN:-}" ] && [[ $DIGITALOCEAN_TOKEN != "$TEST_TOKEN_PREFIX"* ]]
}

# With a real token, every STP_VTEST_* variable replaces something a live run
# must use as it is: the account check, the runs directory, the suite, the
# deadlines. Only the names are shown.
refuse_test_hooks() {
	local name found=0
	token_is_real || return 0
	while read -r name; do
		err "refusing: $name is set, and the token is a real one: a live run uses the real thing only. Unset it"
		found=1
	done < <(compgen -v STP_VTEST_ || true)
	[ "$found" -eq 0 ] || exit 2
}

require_token() {
	[ -n "${DIGITALOCEAN_TOKEN:-}" ] ||
		die "refusing: DIGITALOCEAN_TOKEN is not set in the environment"
	[[ $DIGITALOCEAN_TOKEN =~ ^[[:graph:]]+$ ]] ||
		die "refusing: DIGITALOCEAN_TOKEN contains spaces or control characters"
	refuse_test_hooks
	export DIGITALOCEAN_TOKEN
}

check_environment() {
	[[ $ENVIRONMENT =~ ^[a-z][a-z0-9-]{1,22}[a-z0-9]$ ]] ||
		die "refusing: --environment must be 3 to 24 lower-case letters, digits and dashes"
}

check_run_id() {
	[ -n "$RUN_ID" ] || die "refusing: --run RUN_ID is required"
	[[ $RUN_ID =~ ^[0-9a-f]{8}$ ]] || die "refusing: a run id is 8 hexadecimal characters"
}

check_runs_dir() {
	# The path goes into ssh options and a volume mount, so keep it plain.
	[[ $RUNS =~ ^/[A-Za-z0-9._/@+=-]*$ ]] ||
		die "refusing: the run directory path must be absolute and without spaces, colons, quotes or %"
	# What holds a run's state is also what tells how to destroy it. It must not be
	# in a checkout, where git clean or a fresh clone removes it, nor, for a live
	# run, where the system cleans up by itself.
	local path anchor dir
	path=$(realpath -m -- "$RUNS") || die "refusing: cannot resolve the run directory"
	anchor=$path
	while [ "$anchor" != / ]; do
		[ ! -e "$anchor/.git" ] ||
			die "refusing: the run directory is inside a git checkout ($anchor), where git clean removes it. Give --runs-dir DIR, outside every checkout"
		anchor=$(dirname -- "$anchor")
	done
	case $path/ in
	"$(realpath -- "$REPO")"/*)
		die "refusing: the run directory is inside this checkout, where git clean removes it. Give --runs-dir DIR, outside every checkout"
		;;
	esac
	if token_is_real; then
		for dir in /tmp /var/tmp /dev/shm /run "${TMPDIR:-}" "${XDG_CACHE_HOME:-${HOME:+$HOME/.cache}}"; do
			[ -n "$dir" ] || continue
			case $path/ in
			"$(realpath -m -- "$dir")"/*)
				die "refusing: the run directory is under $dir, which may be cleaned by the system. Give --runs-dir DIR, somewhere that lasts"
				;;
			esac
		done
	fi
}

# Sets TTL_SECONDS from TTL ("90m", "2h"), or 0 if it is not of that form.
read_ttl() {
	TTL_SECONDS=0
	[[ $TTL =~ ^([1-9][0-9]{0,4})([mh])$ ]] || return 0
	case ${BASH_REMATCH[2]} in
	m) TTL_SECONDS=$((BASH_REMATCH[1] * 60)) ;;
	h) TTL_SECONDS=$((BASH_REMATCH[1] * 3600)) ;;
	esac
}

check_cidr() {
	[ -n "$CIDR" ] || die "refusing: --operator-cidr is required (your own IPv4 address followed by /32)"
	case $CIDR in
	0.0.0.0/0 | ::/0) die "refusing: --operator-cidr must not be $CIDR" ;;
	esac
	local octet='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
	[[ $CIDR =~ ^$octet\.$octet\.$octet\.$octet/(2[4-9]|3[0-2])$ ]] ||
		die "refusing: --operator-cidr must be an IPv4 CIDR with a prefix of /24 to /32"
}

print_cost() {
	log "cost at list price, billed per second while the droplets exist:"
	awk -v bm="$BENCH_MONTHLY" -v dm="$DROP_MONTHLY" -v s="$TTL_SECONDS" 'BEGIN {
		b = bm / 672
		d = dm / 672
		t = b + 2 * d
		printf "  bench      s-8vcpu-16gb  %.5f USD/hour (%d USD/month)\n", b, bm
		printf "  HIGH-DROP  s-2vcpu-4gb   %.5f USD/hour (%d USD/month)\n", d, dm
		printf "  LOW-DROP   s-2vcpu-4gb   %.5f USD/hour (%d USD/month)\n", d, dm
		printf "  total                    %.5f USD/hour\n", t
		if (s > 0 && s <= 86400)
			printf "  over the requested %d minutes: about %.2f USD\n", s / 60, t * s / 3600
		print "  Powered-off droplets still bill. The expiry stops nothing by itself:"
		print "  only down.sh or the reaper does. Spend alerts do not cap spending."
	}'
}

# The commit of the repository, resolved once: what is printed to the owner is
# what l4.sh then hands to the suite. COMMIT is empty if there is none.
resolve_commit() {
	COMMIT=$(git -C "$REPO" rev-parse --verify HEAD 2>/dev/null) || COMMIT=
	TREE_DIRTY=0
	[ -z "$(git -C "$REPO" status --porcelain 2>/dev/null)" ] || TREE_DIRTY=1
}

# What the owner is about to confirm, besides the cost.
print_plan() {
	log "environment $ENVIRONMENT, region $REGION, run directory $RUNS"
	[ -z "$EXPECTED_VPC" ] || log "expected default VPC: $EXPECTED_VPC"
	if [ "$PRINT_COMMIT" -eq 1 ]; then
		resolve_commit
		log "commit that will be deployed: ${COMMIT:-unknown}"
		if [ "$TREE_DIRTY" -eq 1 ]; then
			log "note: the working tree has uncommitted changes; only the commit is copied"
		fi
	fi
	[ -z "$PLAN_EXTRA" ] || log "$PLAN_EXTRA"
}

# l4.sh deploys the commit it printed: without one, or with changes in the
# working tree that a reader could take for part of it, the real suite is not
# started. Only the stand-in suite of the offline tests may run without.
require_pinned_commit() {
	[ "$PRINT_COMMIT" -eq 1 ] || return 0
	[ -z "${STP_VTEST_L4_SUITE:-}" ] || return 0
	[[ $COMMIT =~ ^[0-9a-f]{40}$ ]] || die "refusing: there is no commit to deploy in $REPO"
	[ "$TREE_DIRTY" -eq 0 ] ||
		die "refusing: the working tree has uncommitted changes (git status --porcelain); commit or remove them, so that the run is of the commit printed above and nothing else"
}

check_expected_vpc() {
	[ -n "$EXPECTED_VPC" ] ||
		die "refusing: --expected-default-vpc is required: the id of the default VPC of the dedicated team's region"
	[[ $EXPECTED_VPC =~ ^[A-Za-z0-9-]{1,64}$ ]] ||
		die "refusing: --expected-default-vpc must be 1 to 64 letters, digits and dashes"
	[[ $EXPECTED_DROPLETS =~ ^[0-9]{1,4}$ ]] || die "refusing: --expected-droplets must be a whole number"
}

# Every refusal for creating an environment. The cost is printed before any.
check_create() {
	read_ttl
	print_cost
	print_plan
	[ -n "$TTL" ] || die "refusing: --ttl is required, for example --ttl 2h"
	[ "$TTL_SECONDS" -gt 0 ] || die "refusing: --ttl must be a whole number followed by m or h"
	[ "$TTL_SECONDS" -ge "$MIN_TTL_SECONDS" ] ||
		die "refusing: --ttl is below the minimum of $((MIN_TTL_SECONDS / 60))m"
	[ "$TTL_SECONDS" -le "$MAX_TTL_SECONDS" ] ||
		die "refusing: --ttl is above the maximum of $((MAX_TTL_SECONDS / 3600))h"
	[ "$CONFIRM" -eq 1 ] || die "refusing: creating billed resources needs --confirm-create"
	require_token
	require_pinned_commit
	check_cidr
	check_environment
	[[ $REGION =~ ^[a-z]{3}[0-9]$ ]] || die "refusing: --region must be a region slug such as nyc3"
	check_runs_dir
	check_expected_vpc
	require_tools "$ENGINE" ssh ssh-keygen git python3 awk setsid
}

new_run_id() {
	RUN_ID=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
	[[ $RUN_ID =~ ^[0-9a-f]{8}$ ]] || die "could not generate a run id"
}

# OpenTofu in the pinned container, on one run's copy of the definition. It
# replaces the shell it is called in: call it in a subshell or a pipeline.
tofu_exec() { # DIR ARGS...
	local dir=$1
	shift
	# -e NAME passes the token by name: its value is never on a command line.
	exec "${DETACH[@]}" "$ENGINE" run --rm --cap-drop=ALL --security-opt=no-new-privileges \
		-e DIGITALOCEAN_TOKEN -e TF_IN_AUTOMATION=1 \
		-v "$dir:/work:Z" -w /work "$OPENTOFU_IMAGE" "$@"
}

# Copy standard input to the run's log and to the caller. relay.py ignores the
# terminal's signals, is in a session of its own, and reads to the end whatever
# happens on the caller's side. Like tofu_exec, this replaces its shell: call it
# at the end of a pipeline.
keep() {
	trap '' INT TERM HUP
	exec setsid --wait python3 -I -B "$DO_DIR/relay.py" "$RUN_LOG"
}

# One OpenTofu step; the status is the step's. The engine never holds the
# caller's pipe or terminal: podman dies when it writes to one that has gone,
# which would skip a destroy, or end the client while its container goes on
# creating.
tofu_logged() { # DIR ARGS...
	local status=0
	tofu_exec "$@" 2>&1 | keep || status=${PIPESTATUS[0]}
	return "$status"
}

# A Python program that only asks, its output kept in the run's log.
python_logged() { # PROGRAM ARGS...
	local status=0
	"${DETACH[@]}" python3 -I -B "$@" 2>&1 | keep || status=${PIPESTATUS[0]}
	return "$status"
}

# account.py, for a run that exists.
account_check() { # ARGS...
	python_logged "$ACCOUNT_CHECK" "$@"
}

# Create the run directory: the definition as it is now, fresh keys, values.
prepare_run() {
	local dir=$RUNS/$RUN_ID node expires
	mkdir -p -- "$RUNS"
	mkdir -- "$dir" || die "run $RUN_ID is there already; nothing was done to it. Run the command again"
	OWNS_RUN=1
	# First thing: the process making the run. Until it has gone, no other
	# process (down.sh) may remove the run.
	printf '%s\n' "$$" >"$dir/owner"
	RUN_LOG=$RUNS/$RUN_ID.log
	mkdir -- "$dir/tofu"
	cp -- "$INFRA"/opentofu/*.tf "$INFRA/opentofu/.terraform.lock.hcl" "$dir/tofu/"
	ssh-keygen -q -t ed25519 -N '' -C "$ENVIRONMENT-$RUN_ID" -f "$dir/id_ed25519"
	for node in bench high-drop low-drop; do
		ssh-keygen -q -t ed25519 -N '' -C "$node" -f "$dir/hostkey-$node"
	done
	expires=$(date -u -d "+$TTL_SECONDS seconds" +%Y-%m-%dT%H:%M:%SZ)
	printf 'environment=%s\nregion=%s\nexpires_at=%s\n' "$ENVIRONMENT" "$REGION" "$expires" >"$dir/meta"
	python3 -I - "$dir" "$ENVIRONMENT" "$RUN_ID" "$REGION" "$expires" "$CIDR" "$IMAGE" <<'PY'
import json, pathlib, sys

directory, environment, run_id, region, expires_at, operator_cidr, image = sys.argv[1:]
directory = pathlib.Path(directory)
nodes = ("bench", "high-drop", "low-drop")
values = {
    "environment": environment,
    "run_id": run_id,
    "region": region,
    "expires_at": expires_at,
    "operator_cidr": operator_cidr,
    "ssh_public_key": (directory / "id_ed25519.pub").read_text().strip(),
    "host_keys": {
        node: {
            "private": (directory / f"hostkey-{node}").read_text(),
            "public": (directory / f"hostkey-{node}.pub").read_text().strip(),
        }
        for node in nodes
    },
}
if image:
    values["image"] = image
(directory / "tofu/run.auto.tfvars.json").write_text(json.dumps(values, indent=2) + "\n")
# One copy of each private host key is enough.
for node in nodes:
    (directory / f"hostkey-{node}").unlink()
PY
	log "run $RUN_ID: environment $ENVIRONMENT, region $REGION, expires $expires"
	log "what this run says is also kept in $RUN_LOG"
}

# Before anything is created, note what only this account can see: the region's
# default VPC, made by hand and never removed by a run.
record_account() {
	local dir=$RUNS/$RUN_ID vpc
	if ! vpc=$(python3 -I -B "$ACCOUNT_CHECK" anchor "$REGION" 2>&1) ||
		[[ ! $vpc =~ ^[A-Za-z0-9-]{1,64}$ ]]; then
		err "$vpc"
		err "could not note which account this run is for; nothing was created"
		return 1
	fi
	if [ "$vpc" != "$EXPECTED_VPC" ]; then
		err "the token shows the default VPC $vpc in $REGION, not the expected $EXPECTED_VPC: it may be another team's"
		err "the account is not the expected one; nothing was created"
		return 1
	fi
	printf '%s\n' "$vpc" >"$dir/account-vpc"
}

# Before anything is created: list the account, and refuse unless it is what a
# run expects. The record stays beside the run's log, because the run's own
# directory is removed once it is destroyed.
inventory_before() {
	local dir=$RUNS/$RUN_ID expires
	expires=$(sed -n 's/^expires_at=//p' "$dir/meta")
	python_logged "$INVENTORY" before --environment "$ENVIRONMENT" --run "$RUN_ID" \
		--expires-at "$expires" --region "$REGION" --expected-default-vpc "$EXPECTED_VPC" \
		--expected-droplets "$EXPECTED_DROPLETS" --out "$RUNS/$RUN_ID.before.json" && return 0
	err "the account is not what a run expects; nothing was created"
	return 1
}

# After a destroy: list the account again and compare it with the record from
# before. Never repairs anything. A run without a record from before is not
# compared.
inventory_after() { # RUN_ID [tolerate-run-tags]
	local before=$RUNS/$1.before.json args
	if [ ! -s "$before" ]; then
		log "run $1: there is no inventory from before it, so the account was not compared"
		return 0
	fi
	args=(after --before "$before" --out "$RUNS/$1.after.json")
	[ -z "${2:-}" ] || args+=(--tolerate-run-tags)
	python_logged "$INVENTORY" "${args[@]}" && return 0
	err "ACCOUNT CHANGED, or it could not be compared, after run $1; nothing was changed by this check and nothing will be fixed automatically"
	err "list the account: python3 -I deploy/digitalocean/inventory.py list --environment $ENVIRONMENT"
	err "before: $before; after: $RUNS/$1.after.json"
	# A listing can lag after a destroy. down.sh cannot be repeated once a clean
	# destroy has removed the run's directory, so this is the way to compare again.
	local again
	printf -v again 'python3 -I deploy/digitalocean/inventory.py after --before %q --out %q' "$before" "$RUNS/$1.after.json"
	[ -z "${2:-}" ] || again+=" --tolerate-run-tags"
	err "to compare again (with the same token): $again"
	return 1
}

# Host keys are known in advance, so known_hosts is written, never learned.
write_known_hosts() {
	local dir=$RUNS/$RUN_ID
	if ! (tofu_exec "$dir/tofu" output -json) >"$dir/outputs.json" 2>>"$RUN_LOG"; then
		err "could not read the outputs; see $RUN_LOG"
		return 1
	fi
	python3 -I - "$dir" <<'PY'
import ipaddress, json, pathlib, sys

directory = pathlib.Path(sys.argv[1])
addresses = json.loads((directory / "outputs.json").read_text())["ipv4"]["value"]
lines = []
for node in ("bench", "high-drop", "low-drop"):
    address = str(ipaddress.IPv4Address(addresses[node]))
    kind, key = (directory / f"hostkey-{node}.pub").read_text().split()[:2]
    lines.append(f"{address} {kind} {key}\n")
    (directory / f"{node.replace('-', '_')}_ip").write_text(address + "\n")
(directory / "known_hosts").write_text("".join(lines))
PY
}

ssh_node() { # RUN_DIR NODE USER REMOTE_COMMAND
	local dir=$1 node=$2 user=$3 address
	shift 3
	address=$(cat -- "$dir/${node//-/_}_ip")
	# -F /dev/null: no user configuration can loosen host key checking.
	ssh -F /dev/null -i "$dir/id_ed25519" \
		-o IdentitiesOnly=yes -o BatchMode=yes -o ForwardAgent=no \
		-o StrictHostKeyChecking=yes \
		-o "UserKnownHostsFile=$dir/known_hosts" -o GlobalKnownHostsFile=/dev/null \
		-o HostKeyAlgorithms=ssh-ed25519 -o UpdateHostKeys=no \
		-o ConnectTimeout=15 -o ServerAliveInterval=30 \
		"$user@$address" "$@"
}

ssh_bench() { # RUN_DIR REMOTE_COMMAND
	local dir=$1
	shift
	ssh_node "$dir" bench bench "$@"
}

# Waiting for a new machine to boot, not retrying a test. A wrong host key is
# never accepted; it only runs out the clock and fails.
wait_for_ssh() { # RUN_DIR NODE USER
	local dir=$1 node=$2 user=$3 end=$((SECONDS + BOOT_DEADLINE_SECONDS))
	log "waiting up to $((BOOT_DEADLINE_SECONDS / 60)) minutes for the $node host to accept SSH"
	until ssh_node "$dir" "$node" "$user" true >/dev/null 2>"$dir/ssh-wait.log"; do
		if [ "$SECONDS" -ge "$end" ]; then
			err "$(cat -- "$dir/ssh-wait.log")"
			err "the $node host did not accept SSH in time"
			return 1
		fi
		sleep 10
	done
}

wait_for_bench() {
	local dir=$RUNS/$RUN_ID
	wait_for_ssh "$dir" bench bench
	log "waiting for cloud-init to finish on the bench host"
	# cloud-init exits 2 when it finished with warnings; podman is what matters.
	local version
	# shellcheck disable=SC2016 # expanded on the remote host
	if ! version=$(ssh_bench "$dir" 'cloud-init status --wait >/dev/null; s=$?; { [ "$s" -eq 0 ] || [ "$s" -eq 2 ]; } && podman --version' 2>>"$RUN_LOG"); then
		err "cloud-init did not finish, or podman is missing; see $RUN_LOG"
		return 1
	fi
	log "bench host ready: $version"
}

do_up() {
	local dir=$RUNS/$RUN_ID
	prepare_run
	record_account
	inventory_before || exit 2
	tofu_logged "$dir/tofu" init -input=false -lockfile=readonly
	: >"$dir/apply-started" # from here on, only a destroy may remove the run
	# Never cut an apply short: it must finish to record what it made. A signal
	# now takes effect when it has.
	DETACH=(setsid --wait)
	tofu_logged "$dir/tofu" apply -input=false -auto-approve
	DETACH=()
	write_known_hosts
	wait_for_bench
	log "run $RUN_ID is up"
}

# No init first: an apply only starts after an init has succeeded, so the
# provider is already there, and init needs the registry to be reachable.
destroy_run() { # DIR
	local dir=$1
	tofu_logged "$dir/tofu" destroy -input=false -auto-approve && return 0
	err "the destroy failed; running init in case the installation is incomplete, then destroying once more"
	tofu_logged "$dir/tofu" init -input=false -lockfile=readonly || err "init failed too"
	tofu_logged "$dir/tofu" destroy -input=false -auto-approve
}

# The command that looks for what else of a destroyed run is listed.
say_leftovers_command() { # RUN_ID
	local dir=$RUNS/$1 environment expires
	environment=$(sed -n 's/^environment=//p' "$dir/meta")
	expires=$(sed -n 's/^expires_at=//p' "$dir/meta")
	log "run $1: only its droplets were checked. To look for the rest, and remove its unused tags:"
	log "python3 -I deploy/digitalocean/leftovers.py --environment $environment --run $1 --expires-at $expires --account-vpc $(cat -- "$dir/account-vpc") --apply"
}

# Whether the directory of run $1 is a run that prepare_run made whole and that
# no live process is still making. Only then may another process (down.sh)
# remove it: a directory that is anything else holds somebody's files. The
# process that made the run (OWNS_RUN) does not ask, because it must also be
# able to remove a run it failed to finish.
check_run_dir() { # RUN_ID
	local dir=$RUNS/$1 environment pid file
	if [ "$OWNS_RUN" -eq 1 ] && [ "$RUN_ID" = "$1" ]; then
		return 0
	fi
	if [ -L "$dir" ]; then
		err "refusing: $dir is a symbolic link, not a run; nothing was removed"
		return 1
	fi
	for file in meta tofu/run.auto.tfvars.json id_ed25519 owner; do
		if [ ! -f "$dir/$file" ]; then
			err "refusing: $dir is not a whole run (no $file); nothing was removed"
			err "if it is a leftover of a run that never started applying, remove it by hand"
			return 1
		fi
	done
	environment=$(sed -n 's/^environment=//p' "$dir/meta" 2>/dev/null) || environment=
	if [[ ! $environment =~ ^[a-z][a-z0-9-]{1,22}[a-z0-9]$ ]]; then
		err "refusing: $dir/meta names no valid environment; nothing was removed"
		return 1
	fi
	pid=$(cat -- "$dir/owner" 2>/dev/null) || pid=
	if [[ ! $pid =~ ^[0-9]+$ ]]; then
		err "refusing: $dir/owner names no process; nothing was removed"
		return 1
	fi
	if [ -e "/proc/$pid" ]; then
		err "refusing: process $pid, which made run $1, is still running; nothing was removed"
		err "stop it first, or wait until it has finished"
		return 1
	fi
}

# Returns non-zero, keeping the run directory, if anything may be left.
do_down() { # RUN_ID
	local dir=$RUNS/$1
	if [ ! -d "$dir" ]; then
		err "no local run $1; see status.sh, and reap.sh for droplets without local state"
		return 1
	fi
	RUN_LOG=$RUNS/$1.log
	check_run_dir "$1" || return 1
	# Messages about the account name the run's environment, not a default.
	local made
	made=$(sed -n 's/^environment=//p' "$dir/meta" 2>/dev/null) || made=
	[[ $made =~ ^[a-z][a-z0-9-]{1,22}[a-z0-9]$ ]] && ENVIRONMENT=$made
	if [ -e "$dir/apply-started" ]; then
		if [ ! -s "$dir/account-vpc" ]; then
			err "run $1 has no record of its account, so a destroy cannot be trusted"
			return 1
		fi
		# With another team's token every resource looks absent: a destroy
		# would remove nothing, succeed, and take the record of the run with it.
		account_check same-account "$(cat -- "$dir/account-vpc")" || return 1
		destroy_run "$dir" || return 1
		account_check none-left "$1" || return 1
		log "run $1: destroyed"
	else
		log "run $1: apply never started, so nothing was created"
	fi
	# Without a look that follows by itself, say how to make one while the run
	# directory still holds what it needs.
	if [ -e "$dir/apply-started" ] && [ -z "$AFTER_DOWN" ]; then
		say_leftovers_command "$1"
	fi
	rm -rf -- "$dir" || return 1
	log "run $1: local files removed"
}

teardown_failed() { # RUN_ID
	err "TEARDOWN FAILED for run $1. Droplets may still exist and bill."
	err "what happened is in $RUNS/$1.log"
	err "run: deploy/digitalocean/down.sh --run $1"
	err "if that cannot work: reap.sh --apply after the expiry, or delete them in the control panel"
}

# Nothing short of SIGKILL may stop a destroy. Ignoring signals here is not
# enough: the container engine listens again and passes them on, so it also
# runs in its own session.
shield_destroy() {
	trap '' INT TERM HUP PIPE
	DETACH=(setsid --wait)
}

# After a destroy: removes the run's unused tags and fails if anything of the
# run is still listed.
sweep_leftovers() { # ACCOUNT_VPC EXPIRES_AT
	local status=0 args
	args=(--environment "$ENVIRONMENT" --run "$RUN_ID" --expires-at "$2" --account-vpc "$1" --apply)
	"${DETACH[@]}" python3 -I -B "$LEFTOVERS" "${args[@]}" 2>&1 | keep || status=${PIPESTATUS[0]}
	if [ "$status" -ne 0 ]; then
		err "LEFTOVERS of run $RUN_ID may remain; look in the control panel, or run again:"
		err "python3 -I deploy/digitalocean/leftovers.py ${args[*]}"
	fi
	return "$status"
}

# From now until exit, destroy this run on the way out, whatever the way out is.
# With "keep-on-success", a successful exit leaves it running.
teardown_on_exit() { # [keep-on-success]
	KEEP_ON_SUCCESS=${1:-}
	# A reader that goes away must not end this shell before it has torn down.
	trap '' PIPE
	trap finish_run EXIT
	trap 'exit 130' INT
	trap 'exit 143' TERM
	trap 'exit 129' HUP
}

finish_run() {
	local status=$?
	shield_destroy
	trap - EXIT
	set +e
	if [ "$status" -eq 0 ] && [ "$KEEP_ON_SUCCESS" = keep-on-success ]; then
		exit 0
	fi
	if [ "$OWNS_RUN" -eq 1 ] && [ -d "$RUNS/$RUN_ID" ]; then
		local applied=0 vpc='' expires='' tolerate
		# Read now: the destroy removes the run's directory.
		if [ -e "$RUNS/$RUN_ID/apply-started" ]; then
			applied=1
			vpc=$(cat -- "$RUNS/$RUN_ID/account-vpc")
			expires=$(sed -n 's/^expires_at=//p' "$RUNS/$RUN_ID/meta")
		fi
		log "tearing down run $RUN_ID (exit status so far: $status)"
		if ! do_down "$RUN_ID"; then
			teardown_failed "$RUN_ID"
			[ "$status" -ne 0 ] || status=1
		else
			if [ -n "$AFTER_DOWN" ] && [ "$applied" -eq 1 ] && ! "$AFTER_DOWN" "$vpc" "$expires"; then
				[ "$status" -ne 0 ] || status=1
			fi
			# Nothing sweeps the run's own tags unless AFTER_DOWN does.
			if [ "$applied" -eq 1 ]; then
				tolerate=tolerate
				[ -z "$AFTER_DOWN" ] || tolerate=
				inventory_after "$RUN_ID" "$tolerate" || { [ "$status" -ne 0 ] || status=1; }
			fi
		fi
	fi
	exit "$status"
}

do_test() { # RUN_ID
	local dir=$RUNS/$1 commit remote status=0
	if [ ! -s "$dir/bench_ip" ] || [ ! -s "$dir/known_hosts" ]; then
		err "run $1 is not up"
		return 1
	fi
	commit=$(git -C "$REPO" rev-parse --verify HEAD)
	if [ -n "$(git -C "$REPO" status --porcelain)" ]; then
		log "note: the working tree has uncommitted changes; they are not copied"
	fi
	# shellcheck disable=SC2016 # expanded on the remote host
	remote=$(ssh_bench "$dir" 'mktemp -d "$HOME/stp-test.XXXXXXXX"')
	if [[ ! $remote =~ ^/home/bench/stp-test\.[A-Za-z0-9]{8}$ ]]; then
		err "the bench host did not give a usable temporary directory"
		return 1
	fi
	log "copying commit $commit to the bench host"
	git -C "$REPO" archive --format=tar "$commit" | ssh_bench "$dir" "tar -x -C '$remote'"
	log "running the bench and its negative control there"
	ssh_bench "$dir" "cd '$remote' && python3 deploy/virtual/bench.py && python3 deploy/virtual/bench.py --negative-control" || status=$?
	ssh_bench "$dir" "rm -rf -- '$remote'" || err "could not remove $remote on the bench host"
	if [ "$status" -eq 0 ]; then
		log "test passed for commit $commit"
	else
		err "test FAILED for commit $commit (exit $status)"
	fi
	return "$status"
}
