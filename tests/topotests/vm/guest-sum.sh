# shellcheck shell=bash
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# Sourced by build.sh, run.sh and pve.sh, with VMSRC set to this
# directory. The guest scripts that builder/customize.sh installs into
# the rootfs: build.sh records their checksums with the image, and the
# runners refuse an image whose guest scripts differ from their own, so
# a runner never drives a guest of another version.

GUEST_FILES=(guest/topotest-vm-init guest/topotest-vm-job)

guest_sum() {
	(cd "$VMSRC" && sha256sum "${GUEST_FILES[@]}")
}

# Fails unless the rootfs in the output directory $1 has the guest
# scripts of this directory.
guest_matches() {
	[ "$(cat "$1/manifest/rootfs-guest.sha256" 2> /dev/null)" = "$(guest_sum)" ]
}
