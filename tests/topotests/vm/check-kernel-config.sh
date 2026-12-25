#!/usr/bin/env bash
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# Check a kernel config against kernel-features.txt. Every listed option
# must be y or m. Prints each missing option with what needs it and
# exits 1 when one is missing.
#
# usage: check-kernel-config.sh <kernel config> [features file]

set -eu

cfg=${1:?usage: check-kernel-config.sh <kernel config> [features file]}
features=${2:-$(dirname "$(readlink -f "$0")")/kernel-features.txt}

[ -r "$cfg" ] || {
	echo "check-kernel-config: cannot read $cfg" >&2
	exit 2
}

missing=0
checked=0
while read -r opt why; do
	case "$opt" in
	"" | "#"*) continue ;;
	esac
	checked=$((checked + 1))
	val=$(sed -n "s/^${opt}=//p" "$cfg")
	case "$val" in
	y | m) ;;
	*)
		echo "MISSING ${opt} (${val:-not set}): needed for ${why}" >&2
		missing=$((missing + 1))
		;;
	esac
done <"$features"

if [ "$missing" -ne 0 ]; then
	echo "check-kernel-config: $cfg lacks $missing of $checked options" >&2
	exit 1
fi
echo "check-kernel-config: $cfg has all $checked options"
