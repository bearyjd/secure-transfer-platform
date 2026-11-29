#!/usr/bin/env bash
# Check the OpenTofu definition in the pinned container: format, validate, and
# the tests with a mocked provider. No token, no DigitalOcean call.
#
#   infrastructure/check.sh
#
# Only `init` has a network, to download the provider named in the lock file.
# Everything else runs with none.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=infrastructure/tofu-image.env
. "$here/tofu-image.env"
engine=${ENGINE:-podman}

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cp -R "$here/opentofu/." "$work/"
rm -rf -- "$work/.terraform"

tofu() { # NETWORK ARGS...
	local network=$1
	shift
	echo "== tofu $* (network: $network)"
	# No -e DIGITALOCEAN_TOKEN: a token in the caller's environment stays out.
	"$engine" run --rm --network="$network" --cap-drop=ALL \
		--security-opt=no-new-privileges -e TF_IN_AUTOMATION=1 \
		-v "$work:/work:Z" -w /work "$OPENTOFU_IMAGE" "$@"
}

tofu none version
tofu none fmt -check -diff -recursive
tofu private init -input=false -backend=false -lockfile=readonly -no-color
tofu none validate -no-color
tofu none test -no-color
echo "infrastructure/check.sh: ok"
