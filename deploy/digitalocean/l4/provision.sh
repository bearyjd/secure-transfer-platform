#!/usr/bin/env bash
# Runs as root on a new host of one L4 run, fed to it over SSH:
#
#   ssh root@HOST bash -s -- bench|high-drop|low-drop < provision.sh
#
# Installs podman and, on a drop host, makes the unprivileged user that runs the
# services and lets it listen on port 443.
set -euo pipefail

# The script arrives on standard input. All of it is read before anything runs,
# so that no program started here can consume the rest of it.
main() {
	host=${1:-}
	packages=()
	case $host in
	bench) user=bench packages=(make git) ;;
	# For rootless podman under a lingering user, that user's D-Bus. Recommended
	# packages are left out below, so it is asked for by name.
	high-drop | low-drop) user=stp packages=(dbus-user-session) ;;
	*)
		echo "provision.sh: the host is bench, high-drop or low-drop" >&2
		exit 2
		;;
	esac

	# 2: finished with warnings. What matters is checked below.
	status=0
	cloud-init status --wait >/dev/null || status=$?
	if [ "$status" -ne 0 ] && [ "$status" -ne 2 ]; then
		echo "provision.sh: cloud-init failed (exit $status)" >&2
		exit 1
	fi

	export DEBIAN_FRONTEND=noninteractive
	apt-get update -q
	apt-get install -y -q --no-install-recommends \
		podman uidmap slirp4netns passt netavark aardvark-dns iptables python3 ca-certificates "${packages[@]}"

	if [ "$user" = stp ]; then
		id stp >/dev/null 2>&1 || useradd --create-home --shell /bin/bash stp
		install -d -m 0700 -o stp -g stp /home/stp/.ssh
		install -m 0600 -o stp -g stp /root/.ssh/authorized_keys /home/stp/.ssh/authorized_keys
		# For every unprivileged process on this single-purpose test host.
		printf 'net.ipv4.ip_unprivileged_port_start=443\n' >/etc/sysctl.d/90-stp-l4.conf
		sysctl -q -p /etc/sysctl.d/90-stp-l4.conf
	fi
	loginctl enable-linger "$user"

	# deploy/podman/appliance.py needs podman 5 or newer.
	version=$(podman version --format '{{.Client.Version}}')
	if [[ ! $version =~ ^([0-9]+)\. ]] || [ "${BASH_REMATCH[1]}" -lt 5 ]; then
		echo "provision.sh: podman 5 or newer is needed; found $version" >&2
		exit 1
	fi
	echo "provision.sh: $host is ready with podman $version"
}

main "$@" </dev/null
