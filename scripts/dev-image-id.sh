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

# read_once FILE: print FILE's contents, read in one go; fail if unreadable
# or if it holds anything but [0-9a-z:] and at most one final newline. The
# bytes are checked as a hex dump, because bash command substitution would
# silently drop NUL bytes and strip extra trailing newlines.
read_once() {
	local hex body content="" i
	hex=$(head -c 128 -- "$1" | od -An -v -tx1 | tr -d ' \n') || fail "cannot read $1"
	[[ $hex =~ ^([0-9a-f]{2})*$ ]] || fail "cannot read $1"
	(( ${#hex} <= 2 * 72 )) || fail "$1 is too large to be an image record"
	body=${hex%0a}
	for ((i = 0; i < ${#body}; i += 2)); do
		case ${body:i:2} in
		3[0-9] | 3a | 6[1-9a-f] | 7[0-9a]) content+=$(printf "\\x${body:i:2}") ;;
		*) fail "$1 holds an unexpected byte 0x${body:i:2}" ;;
		esac
	done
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
