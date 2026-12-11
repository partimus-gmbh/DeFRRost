#!/usr/bin/env bash
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# Remove logs or build caches of the topotest VM. Files the guest wrote
# as a user other than root belong to subordinate ids on the host, so
# a plain rm cannot remove them. This runs rm with the id map of the VM.
# A directory that a run has reserved (runner-lib.sh) is not removed:
# rm.sh takes the same reservation first and removes nothing when one
# of the directories is in use.
#
# usage: rm.sh <path>...

set -eu

VMSRC=$(dirname "$(readlink -f "$0")")
# shellcheck source=runner-lib.sh
. "$VMSRC/runner-lib.sh"
vm_idmap
[ $# -gt 0 ] || exit 0
fd=20
for p in "$@"; do
	[ -d "$p" ] && [ ! -L "$p" ] || continue
	reserve_dir "$fd" "$p" directory || exit 1
	fd=$((fd + 1))
done
unshare "${IDMAP[@]}" rm -rf -- "$@"
