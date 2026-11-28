#!/usr/bin/env bash
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# Build the topotest VM from the pinned inputs: download and verify
# them, build the rootfs image and the kernels with their initramfs in
# the pinned builder container, check every kernel's config and boot
# it once. See README.md.
#
# usage: build.sh [--out DIR] [--kernels "NAME..."] [--kernel-dir NAME=DIR]...
#                 [--no-rootfs] [--no-boot-check]
# TOPOTEST_VM_DIR must be set. Outputs go to $TOPOTEST_VM_DIR/out unless
# --out is given, downloads are cached in $TOPOTEST_VM_DIR/downloads.
# --kernel-dir adds kernel NAME built elsewhere: DIR holds vmlinuz,
# config and modroot/lib/modules/<release>/ (make modules_install
# INSTALL_MOD_PATH=DIR/modroot).

set -eu -o pipefail

VMSRC=$(dirname "$(readlink -f "$0")")
: "${TOPOTEST_VM_DIR:?TOPOTEST_VM_DIR must be set, see README.md}"
# shellcheck source=pins.conf
. "$VMSRC/pins.conf"

out=$TOPOTEST_VM_DIR/out
kernels=""
kdirs=()
dirkernels=""
rootfs=1
bootcheck=1
while [ $# -gt 0 ]; do
	case "$1" in
	--out)
		out=$2
		shift
		;;
	--kernels)
		kernels=$2
		shift
		;;
	--kernel-dir)
		case "$2" in
		[a-z0-9]*=/*) ;;
		*)
			echo "F: --kernel-dir wants NAME=/absolute/dir, not $2" >&2
			exit 1
			;;
		esac
		[[ ${2%%=*} =~ ^[a-z0-9][a-z0-9.-]*$ ]] || {
			echo "F: bad kernel name ${2%%=*}" >&2
			exit 1
		}
		[ -d "${2#*=}" ] || {
			echo "F: no directory ${2#*=}" >&2
			exit 1
		}
		kdirs+=(-v "$(readlink -f "${2#*=}"):/kdirs/${2%%=*}:ro")
		dirkernels="$dirkernels ${2%%=*}"
		shift
		;;
	--no-rootfs) rootfs=0 ;;
	--no-boot-check) bootcheck=0 ;;
	*)
		sed -n '2,/^$/s/^# \{0,1\}//p' "$0" >&2
		exit 1
		;;
	esac
	shift
done
if [ -z "$kernels" ] && [ -z "$dirkernels" ]; then
	for f in "$VMSRC"/kernels/*.lock; do
		kernels="$kernels $(basename "$f" .lock)"
	done
fi

dl=$TOPOTEST_VM_DIR/downloads
mkdir -p "$dl" "$out/manifest" "$TOPOTEST_VM_DIR/cache/apt" "$TOPOTEST_VM_DIR/logs"
out=$(readlink -f "$out")
start=$SECONDS

# Running VMs hold a shared lock on their outputs (run.sh).
exec 8>> "$out/.lock"
flock -x -n 8 || {
	echo "F: VMs are running from $out, wait for them or use --out" >&2
	exit 1
}

log() { echo "=> build: $*"; }

# Download one locked input unless the cache has it, then verify it.
fetch() {
	local file=$1 sum=$2 url=$3 manifest=$4
	if [ ! -e "$dl/$file" ]; then
		log "download $file"
		curl -sSfL --retry 3 -o "$dl/.$file.part" "$url"
		mv "$dl/.$file.part" "$dl/$file"
	fi
	echo "$sum  $dl/$file" | sha256sum -c --quiet - || {
		echo "F: checksum mismatch for $file (expected $sum)" >&2
		exit 1
	}
	[ -z "$manifest" ] || echo "$sum  $file" >> "$manifest"
}

# The manifest describes what is in $out: the rootfs inputs are
# recorded when the rootfs is built, the builder records each kernel's
# inputs next to it. Files of the older layout (one disk with the
# modules of every kernel) go.
rm -f "$out/disk.img" "$out/manifest/disk.img.sha256" "$out/manifest/inputs.sha256"
locks=()
if [ $rootfs = 1 ]; then
	: > "$out/manifest/rootfs-inputs.sha256.new"
	locks+=("$VMSRC/inputs.lock")
fi
for k in $kernels; do
	locks+=("$VMSRC/kernels/$k.lock")
done
for lock in "${locks[@]}"; do
	[ -r "$lock" ] || {
		echo "F: no lock file $lock" >&2
		exit 1
	}
	m=""
	[ "$lock" != "$VMSRC/inputs.lock" ] || m=$out/manifest/rootfs-inputs.sha256.new
	while read -r file sum url; do
		case "$file" in "" | "#"*) continue ;; esac
		fetch "$file" "$sum" "$url" "$m"
	done < "$lock"
done
log "all inputs verified"

log "builder image $BUILDER_IMAGE"
docker pull -q "$BUILDER_IMAGE" > /dev/null
docker run --rm --privileged \
	-e OWNER="$(id -u):$(id -g)" -e BUILD_ROOTFS="$rootfs" -e KERNELS="$kernels $dirkernels" \
	-v "$VMSRC:/vm:ro" -v "$dl:/dl:ro" -v "$out:/out" "${kdirs[@]}" \
	-v "$TOPOTEST_VM_DIR/cache/apt:/aptcache" \
	"$BUILDER_IMAGE" bash /vm/builder/in-container.sh

kernels="$kernels $dirkernels"
for k in $kernels; do
	"$VMSRC/check-kernel-config.sh" "$out/kernels/$k/config"
done

if [ $bootcheck = 1 ]; then
	# The boot checks run VMs from the new outputs.
	flock -s 8
	for k in $kernels; do
		log "boot check of $k"
		rm -f "$out/kernels/$k/boot-seconds"
		blog=$TOPOTEST_VM_DIR/logs/boot-check-$k
		rm -rf "$blog"
		TOPOTEST_VM_OUT=$out TOPOTEST_VM_KERNEL=$k TOPOTEST_VM_RAW=1 \
			TOPOTEST_VM_MEM=2048 TOPOTEST_VM_CPUS=2 TOPOTEST_LOGS=$blog \
			TOPOTEST_FRR=$(readlink -f "$VMSRC/../../..") \
			TOPOTEST_BUILDCACHE=$blog/persist \
			"$VMSRC/run.sh" bash /root/host-frr/tests/topotests/vm/guest/kernel-probe.sh \
			| tee "$blog.log"
		awk '/^TOPOTEST-VM-READY/ { print $2 }' "$blog.log" > "$out/kernels/$k/boot-seconds"
		log "$k booted in $(cat "$out/kernels/$k/boot-seconds") s"
	done
fi

if [ $rootfs = 1 ]; then
	mv "$out/manifest/rootfs-inputs.sha256.new" "$out/manifest/rootfs-inputs.sha256"
	(cd "$out" && sha256sum rootfs.img) > "$out/manifest/rootfs.img.sha256"
fi
log "done in $((SECONDS - start)) s, outputs in $out"
