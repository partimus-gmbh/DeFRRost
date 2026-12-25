#!/usr/bin/env bash
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# Build the topotest VM from the pinned inputs: download and verify
# them, build the rootfs image and the kernels with their initramfs in
# the pinned builder container, check every kernel's config and boot
# it once, then publish the outputs. See README.md.
#
# usage: build.sh [--out DIR] [--kernels "NAME..."] [--kernel-dir NAME=DIR]...
#                 [--no-rootfs] [--no-boot-check]
# TOPOTEST_VM_DIR must be set. Outputs go to $TOPOTEST_VM_DIR/out unless
# --out is given, downloads are cached in $TOPOTEST_VM_DIR/downloads.
# TOPOTEST_VM_BUILD_CPUS=N caps the builder container at N CPUs and its
# make jobs at N, for a build beside other work on the machine.
# --kernel-dir adds kernel NAME built elsewhere: DIR holds vmlinuz,
# config and modroot/lib/modules/<release>/ (make modules_install
# INSTALL_MOD_PATH=DIR/modroot). A NAME of kernels/ built this way
# takes the place of the locked one. Each kernel is given once, by
# --kernels or by --kernel-dir.

set -eu -o pipefail

VMSRC=$(dirname "$(readlink -f "$0")")
: "${TOPOTEST_VM_DIR:?TOPOTEST_VM_DIR must be set, see README.md}"
# shellcheck source=pins.conf
. "$VMSRC/pins.conf"
# shellcheck source=guest-sum.sh
. "$VMSRC/guest-sum.sh"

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
cpus=()
if [ -n "${TOPOTEST_VM_BUILD_CPUS:-}" ]; then
	[[ $TOPOTEST_VM_BUILD_CPUS =~ ^[1-9][0-9]*$ ]] || {
		echo "F: TOPOTEST_VM_BUILD_CPUS wants a number of CPUs, not $TOPOTEST_VM_BUILD_CPUS" >&2
		exit 1
	}
	cpus=(--cpus "$TOPOTEST_VM_BUILD_CPUS" -e BUILD_JOBS="$TOPOTEST_VM_BUILD_CPUS")
fi
if [ -z "$kernels" ] && [ -z "$dirkernels" ]; then
	for f in "$VMSRC"/kernels/*.lock; do
		kernels="$kernels $(basename "$f" .lock)"
	done
fi
# Every kernel once, from one source, resolved before anything changes:
# the build, the checks and the publication use this one list. A name
# given twice would be published twice, the second time moving the
# first one's output away.
all=""
add_kernel() {
	case " $all " in *" $1 "*)
		echo "F: kernel $1 is given more than once (--kernels, --kernel-dir), give it once" >&2
		exit 1
		;;
	esac
	all="$all $1"
}
for k in $dirkernels; do
	add_kernel "$k"
done
for k in $kernels; do
	[[ $k =~ ^[a-z0-9][a-z0-9.-]*$ ]] || {
		echo "F: bad kernel name $k" >&2
		exit 1
	}
	[ -r "$VMSRC/kernels/$k.lock" ] || {
		echo "F: no lock file $VMSRC/kernels/$k.lock" >&2
		exit 1
	}
	add_kernel "$k"
done

dl=$TOPOTEST_VM_DIR/downloads
mkdir -p "$dl" "$out/manifest" "$out/kernels" "$TOPOTEST_VM_DIR/cache/apt"
out=$(readlink -f "$out")
start=$SECONDS

# Whoever reads the outputs holds a shared lock on them (run.sh for the
# whole run, pve.sh while it uploads), the build holds it exclusively
# until the new outputs are published.
exec 8>> "$out/.lock"
flock -x -n 8 || {
	echo "F: $out is in use (VMs run from it or pve.sh uploads it), wait or use --out" >&2
	exit 1
}

# Everything is built into a staging directory and checked there: the
# boot checks run VMs from it. Only then the outputs move into $out,
# the rootfs image together with its manifest, so a reader never sees
# an image with the checksum of another one.
stage=$out/.build
rm -rf "$stage"
mkdir -p "$stage/manifest" "$stage/kernels"

log() { echo "=> build: $*"; }

# Download one locked input unless the cache has it, then verify it.
# The cache is shared by all builds: a file is downloaded once, under a
# lock of its own, and kept only when it is verified.
fetch() {
	local file=$1 sum=$2 url=$3 manifest=$4 t
	exec 6> "$dl/.$file.lock"
	flock 6
	if [ ! -e "$dl/$file" ]; then
		log "download $file"
		t=$(mktemp "$dl/.$file.XXXXXX")
		curl -sSfL --retry 3 -o "$t" "$url"
		echo "$sum  $t" | sha256sum -c --quiet - || {
			rm -f "$t"
			echo "F: checksum mismatch for the download of $file (expected $sum)" >&2
			exit 1
		}
		mv "$t" "$dl/$file"
	fi
	exec 6>&-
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
	: > "$stage/manifest/rootfs-inputs.sha256"
	locks+=("$VMSRC/inputs.lock")
elif [ $bootcheck = 1 ]; then
	# the boot checks run the kernels with the rootfs of $out
	if [ ! -r "$out/rootfs.img" ] || [ ! -r "$out/manifest/rootfs.img.sha256" ]; then
		echo "F: no rootfs in $out for the boot checks, build without --no-rootfs" >&2
		exit 1
	fi
	guest_matches "$out" || {
		echo "F: the rootfs in $out has other guest scripts than $VMSRC, build without --no-rootfs" >&2
		exit 1
	}
	ln "$out/rootfs.img" "$stage/rootfs.img"
	cp "$out/manifest/rootfs.img.sha256" "$out/manifest/rootfs-guest.sha256" "$stage/manifest/"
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
	[ "$lock" != "$VMSRC/inputs.lock" ] || m=$stage/manifest/rootfs-inputs.sha256
	while read -r file sum url; do
		case "$file" in "" | "#"*) continue ;; esac
		fetch "$file" "$sum" "$url" "$m"
	done < "$lock"
done
log "all inputs verified"

log "builder image $BUILDER_IMAGE"
docker pull -q "$BUILDER_IMAGE" > /dev/null
# The label tells the builder of this output directory from other
# containers on the machine (docker ps --filter label=...).
docker run --rm --privileged --label "frr-topotest-vm.build=$out" "${cpus[@]}" \
	-e OWNER="$(id -u):$(id -g)" -e BUILD_ROOTFS="$rootfs" -e KERNELS="$all" \
	-v "$VMSRC:/vm:ro" -v "$dl:/dl:ro" -v "$stage:/out" "${kdirs[@]}" \
	-v "$TOPOTEST_VM_DIR/cache/apt:/aptcache" \
	"$BUILDER_IMAGE" bash /vm/builder/in-container.sh

for k in $all; do
	"$VMSRC/check-kernel-config.sh" "$stage/kernels/$k/config"
done
if [ $rootfs = 1 ]; then
	(cd "$stage" && sha256sum rootfs.img) > "$stage/manifest/rootfs.img.sha256"
fi
# The builder recorded the guest scripts the rootfs holds, read from
# the rootfs itself. The runners of this checkout refuse a rootfs with
# other ones, so it is not published: the scripts changed during the
# build.
if [ $rootfs = 1 ] && ! guest_matches "$stage"; then
	echo "F: the guest scripts in $VMSRC changed during the build, the rootfs in $stage has the earlier ones, run build.sh again" >&2
	exit 1
fi

if [ $bootcheck = 1 ]; then
	for k in $all; do
		log "boot check of $k"
		# Its logs and build cache are this build's: they live in the
		# staging directory, the logs go out with the kernel.
		K=$stage/kernels/$k
		# The guest RAM of a run: the kernel unpacks its initramfs into
		# RAM and the init copies the modules into a tmpfs, the PVE
		# kernels' 920 MiB of modules do not fit into 2 GiB.
		TOPOTEST_VM_OUT=$stage TOPOTEST_VM_KERNEL=$k TOPOTEST_VM_RAW=1 \
			TOPOTEST_VM_CPUS=2 TOPOTEST_LOGS=$K/boot-check \
			TOPOTEST_FRR=$(readlink -f "$VMSRC/../../..") \
			TOPOTEST_BUILDCACHE=$stage/boot-cache/$k \
			"$VMSRC/run.sh" bash /root/host-frr/tests/topotests/vm/guest/kernel-probe.sh \
			| tee "$K/boot-check.log"
		"$VMSRC/rm.sh" "$stage/boot-cache/$k"
		awk '/^TOPOTEST-VM-READY/ { print $2 }' "$K/boot-check.log" > "$K/boot-seconds"
		log "$k booted in $(cat "$K/boot-seconds") s"
	done
fi

# Publish: each kernel directory is swapped whole, the rootfs image
# goes last, the lock keeps readers out until all of it is in place.
for k in $all; do
	rm -rf "$out/kernels/.$k.old"
	[ ! -e "$out/kernels/$k" ] || mv "$out/kernels/$k" "$out/kernels/.$k.old"
	mv "$stage/kernels/$k" "$out/kernels/$k"
	rm -rf "$out/kernels/.$k.old"
done
if [ $rootfs = 1 ]; then
	mv -f "$stage/rootfs.tar" "$out/rootfs.tar"
	mv -f "$stage/rootfs.img" "$out/rootfs.img"
else
	rm -f "$stage/rootfs.img" "$stage/manifest/rootfs.img.sha256" \
		"$stage/manifest/rootfs-guest.sha256"
fi
for f in "$stage"/manifest/*; do
	mv -f "$f" "$out/manifest/"
done
rm -rf "$stage"
log "done in $((SECONDS - start)) s, outputs in $out"
