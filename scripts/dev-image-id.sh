#!/usr/bin/env bash
# The toolchain image record: the immutable ID of the image built for a given
# hash of deploy/dev. Used by the Makefile; not meant to be run by hand.
#
#   dev-image-id.sh check  ENGINE RECORD INPUTS
#       Read RECORD once and print the image ID it holds, only if that is an
#       immutable ID (sha256:<64 hex>, never a tag), the engine can inspect
#       it, the inspected ID is the same, and the image carries the label
#       stp.dev.inputs=INPUTS. Fails otherwise, printing nothing on stdout.
#       The caller launches with the ID printed, never by re-reading RECORD.
#
#   dev-image-id.sh commit ENGINE RECORD INPUTS IIDFILE
#       Take the ID a build wrote to IIDFILE, check it as above, and write it
#       to RECORD atomically. Prints the ID.
set -euo pipefail

fail() { echo "dev-image-id: $*" >&2; exit 1; }

# check_id ENGINE ID INPUTS: fail unless ID is a valid, matching image.
check_id() {
	local engine=$1 id=$2 inputs=$3 out got label
	[[ $id =~ ^sha256:[0-9a-f]{64}$ ]] || fail "image record holds '$id', not an immutable image ID"
	out=$("$engine" image inspect --format '{{.Id}} {{index .Config.Labels "stp.dev.inputs"}}' "$id") ||
		fail "cannot inspect image $id"
	got=${out%% *}
	label=${out#* }
	[[ $got == sha256:* ]] || got=sha256:$got
	[[ $got == "$id" ]] || fail "image $id inspects as $got"
	[[ $label == "$inputs" ]] || fail "image $id was built from inputs '$label', expected '$inputs'"
}

# read_once FILE: print FILE's contents, read in one go; fail if unreadable.
read_once() {
	local content
	content=$(<"$1") || fail "cannot read $1"
	printf '%s' "$content"
}

mode=${1:-}
case "$mode" in
check)
	[ $# -eq 4 ] || fail "usage: dev-image-id.sh check ENGINE RECORD INPUTS"
	engine=$2 record=$3 inputs=$4
	id=$(read_once "$record")
	check_id "$engine" "$id" "$inputs"
	printf '%s\n' "$id"
	;;
commit)
	[ $# -eq 5 ] || fail "usage: dev-image-id.sh commit ENGINE RECORD INPUTS IIDFILE"
	engine=$2 record=$3 inputs=$4 iidfile=$5
	id=$(read_once "$iidfile")
	# Some engines write the bare hex ID.
	[[ $id =~ ^[0-9a-f]{64}$ ]] && id=sha256:$id
	check_id "$engine" "$id" "$inputs"
	tmp=$(mktemp -- "$record.XXXXXX")
	printf '%s\n' "$id" >"$tmp"
	mv -f -- "$tmp" "$record"
	rm -f -- "$iidfile"
	printf '%s\n' "$id"
	;;
*)
	fail "usage: dev-image-id.sh check|commit ..."
	;;
esac
