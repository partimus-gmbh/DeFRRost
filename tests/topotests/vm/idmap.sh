# shellcheck shell=bash
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# Sourced by run.sh and rm.sh. The guest's ids map to host ids like this:
# guest root is the calling user, guest ids 1 and up are the user's
# subordinate ids from /etc/subuid and /etc/subgid. virtiofsd runs in a
# user namespace with this map, so chown in the guest is kept on the
# host (e.g. the frr group of the router log directories) and files
# that guest root writes belong to the calling user.

# Set IDMAP to the unshare(1) options for this map.
vm_idmap() {
	local uid gid user su sg
	uid=$(id -u)
	gid=$(id -g)
	user=$(id -un)
	su=$(awk -F: -v u="$user" -v n="$uid" '$1 == u || $1 == n { print $2 ":" $3; exit }' /etc/subuid 2>/dev/null)
	sg=$(awk -F: -v u="$user" -v n="$uid" '$1 == u || $1 == n { print $2 ":" $3; exit }' /etc/subgid 2>/dev/null)
	if [ -z "$su" ] || [ -z "$sg" ]; then
		echo "topotest-vm: $user needs a range in /etc/subuid and /etc/subgid" >&2
		return 1
	fi
	# shellcheck disable=SC2034 # used by the callers
	IDMAP=(--map-users="0:$uid:1" --map-users="1:${su%%:*}:${su#*:}"
		--map-groups="0:$gid:1" --map-groups="1:${sg%%:*}:${sg#*:}"
		--setuid 0 --setgid 0)
}
