# shellcheck shell=bash
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# Sourced by build.sh, run.sh, pve.sh and builder/in-container.sh, with
# VMSRC set to this directory. The guest scripts that
# builder/customize.sh installs into the rootfs, each as
# /usr/local/sbin/<its name>: the builder records the checksums of the
# scripts in the rootfs it made, and the runners refuse an image whose
# guest scripts differ from their own, so a runner never drives a
# guest of another version.

GUEST_FILES=(guest/topotest-vm-init guest/topotest-vm-job)

# The checksums of the guest scripts of this directory
guest_sum() {
	(cd "$VMSRC" && sha256sum "${GUEST_FILES[@]}")
}

# The checksums of the guest scripts in the rootfs tarball $1, in the
# format of guest_sum: what the image made from it holds, whatever the
# checkout has by then.
guest_sum_tar() {
	local f s
	for f in "${GUEST_FILES[@]}"; do
		s=$(tar -xOf "$1" "./usr/local/sbin/${f##*/}" | sha256sum) || return 1
		echo "${s%% *}  $f"
	done
}

# Fails unless the rootfs in the output directory $1 has the guest
# scripts of this directory.
guest_matches() {
	[ "$(cat "$1/manifest/rootfs-guest.sha256" 2> /dev/null)" = "$(guest_sum)" ]
}
