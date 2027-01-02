#!/bin/bash
# SPDX-License-Identifier: MIT
#
# Copyright 2018 Network Device Education Foundation, Inc. ("NetDEF")

# Load shared functions
CDIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. $CDIR/funcs.sh

set -e

# The daemons run as frr and open files below /tmp/topotests that the
# tests wrote as root. A runner that starts this script with a tight
# umask (the QEMU guest agent: 077) makes those files unreadable for
# them, and a daemon that reopens its log file then loses it.
log_info "umask was $(umask), set to 022"
umask 022

#
# Script begin
#
"${CDIR}/compile_frr.sh"
"${CDIR}/openvswitch.sh"

cd "${FRR_BUILD_DIR}/tests/topotests"

log_info "Setting permissions on /tmp so we can generate logs"
chmod 1777 /tmp

# The logs of a long run are many gigabytes. A runner whose /tmp is in memory
# names a directory on its disk for them (vm/pve.sh). What the last job left
# there goes.
if [ -n "${TOPOTEST_RUNDIR_DISK:-}" ] && mountpoint -q "$(dirname "$TOPOTEST_RUNDIR_DISK")"; then
	log_info "Logs of the routers on the disk, $TOPOTEST_RUNDIR_DISK"
	rm -rf "$TOPOTEST_RUNDIR_DISK"
	# The space goes back to the storage of the VM. ext4 trims what is
	# free on the disk, so its journal is written out first.
	sync -f "$(dirname "$TOPOTEST_RUNDIR_DISK")"
	fstrim -v "$(dirname "$TOPOTEST_RUNDIR_DISK")" || log_info "The disk takes no trim"
	mkdir -p "$TOPOTEST_RUNDIR_DISK" /tmp/topotests
	mount --bind "$TOPOTEST_RUNDIR_DISK" /tmp/topotests
fi

# ExaBGP warns and stalls ~15s per peer when reverse DNS for peer hostnames
# is missing (e.g. bgp_peer_shut starts twenty ExaBGP peers).
if ! grep -qE '[[:space:]]peer1([[:space:]]|$)' /etc/hosts; then
	log_info "Adding ExaBGP peer hostnames to /etc/hosts for faster startup"
	peer_hosts=""
	for i in $(seq 1 20); do
		peer_hosts+=" peer${i}"
	done
	echo "127.0.0.1${peer_hosts}" >> /etc/hosts
fi

# This is a MUST, otherwise we have:
# AddressSanitizer:DEADLYSIGNAL
# Segmentation fault
sysctl -w vm.mmap_rnd_bits=28

if [ $# -eq 0 ] || ([[ "$1" != /* ]] && [[ "$1" != ./* ]]); then
	export TOPOTESTS_CHECK_MEMLEAK=/tmp/memleak_
	export TOPOTESTS_CHECK_STDERR=Yes
	set -- pytest \
		--junitxml /tmp/topotests.xml \
		"$@"
fi

exec "$@"
