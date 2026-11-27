#!/usr/bin/env bash
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# Remove logs or build caches of the topotest VM. Files the guest wrote
# as a user other than root belong to subordinate ids on the host, so
# a plain rm cannot remove them. This runs rm with the id map of the VM.
#
# usage: rm.sh <path>...

set -eu

# shellcheck source=idmap.sh
. "$(dirname "$(readlink -f "$0")")/idmap.sh"
vm_idmap
[ $# -gt 0 ] || exit 0
exec unshare "${IDMAP[@]}" rm -rf -- "$@"
