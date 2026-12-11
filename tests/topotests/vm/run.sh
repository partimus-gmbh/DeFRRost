#!/usr/bin/env bash
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# Run the topotests in a QEMU/KVM VM with a selectable kernel. The VM
# counterpart of docker/frr-topotests.sh: same arguments, same
# environment variables, same paths inside the guest, so results
# compare directly. See README.md.

set -eu -o pipefail

VMSRC=$(dirname "$(readlink -f "$0")")

usage() {
	cat >&2 <<-EOF
	usage: $0 [args...]

	Arguments go to pytest, or are run as a command after the FRR build
	when the first one starts with / or ./ (as with frr-topotests.sh).

	TOPOTEST_VM_DIR      Required. Holds out/ (from build.sh), the build
	                     caches and the runtime files of the VMs.
	TOPOTEST_VM_KERNEL   Kernel: a name from kernels/*.lock built by
	                     build.sh (default mainline), or the path of a
	                     directory laid out like out/kernels/<name>.
	TOPOTEST_VM_MEM      Guest RAM in MiB. Default 4096 plus 3072 per
	                     pytest worker (-n).
	TOPOTEST_VM_CPUS     vCPUs. Default: host CPUs, at most 16.
	TOPOTEST_VM_RAW      1: run the arguments as a command without the
	                     FRR build (used by the boot check).
	TOPOTEST_LOGS        Log directory, mounted on /tmp in the guest.
	                     Default \$TOPOTEST_VM_DIR/logs/default. Emptied
	                     before the job, a directory with files of
	                     another kind is refused.
	TOPOTEST_BUILDCACHE  Build cache directory, mounted on /root/persist.
	                     A bare name is a directory below
	                     \$TOPOTEST_VM_DIR/buildcache. Default "default".
	                     A directory with other files is refused.
	                     The log directory and the build cache belong to
	                     one run at a time, a second run is refused.
	TOPOTEST_FRR         FRR tree to test. Default: the git tree of the
	                     current directory.
	TOPOTEST_CLEAN, TOPOTEST_VERBOSE, TOPOTEST_DOC, TOPOTEST_SANITIZER
	                     As for frr-topotests.sh.
	EOF
	exit 1
}

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
	usage
fi

: "${TOPOTEST_VM_DIR:?TOPOTEST_VM_DIR must be set, see $0 -h}"
OUT=${TOPOTEST_VM_OUT:-$TOPOTEST_VM_DIR/out}
kernel=${TOPOTEST_VM_KERNEL:-mainline}
case "$kernel" in
*/*) K=$(readlink -f "$kernel") ;;
*) K=$OUT/kernels/$kernel ;;
esac
for f in "$K/vmlinuz" "$K/initramfs.img" "$K/release" "$OUT/rootfs.img"; do
	[ -r "$f" ] || {
		echo "topotest-vm: missing $f, run build.sh first" >&2
		exit 1
	}
done
# shellcheck source=guest-sum.sh
. "$VMSRC/guest-sum.sh"
# shellcheck source=runner-lib.sh
. "$VMSRC/runner-lib.sh"
# A shared lock on the outputs for the whole run: build.sh replaces
# them only when no VM uses them.
exec 8>> "$OUT/.lock"
flock -s 8
guest_matches "$OUT" || {
	echo "topotest-vm: the rootfs in $OUT has other guest scripts than $VMSRC, run build.sh" >&2
	exit 1
}

kver=$(cat "$K/release")
# The build cache belongs to one userland: the guest empties it when
# the rootfs it was built with differs.
userland=$(cut -c1-12 "$OUT/manifest/rootfs.img.sha256")
[[ $userland =~ ^[0-9a-f]{12}$ ]] || {
	echo "topotest-vm: no checksum in $OUT/manifest/rootfs.img.sha256, run build.sh" >&2
	exit 1
}

# The log directory and the build cache are this run's alone from here
# on (runner-lib.sh), the log directory starts empty: whatever it holds
# at the end comes from this job.
TOPOTEST_LOGS=${TOPOTEST_LOGS:-$TOPOTEST_VM_DIR/logs/default}
mkdir -p "$TOPOTEST_LOGS"
TOPOTEST_LOGS=$(readlink -f "$TOPOTEST_LOGS")
reserve_logs 4 "$TOPOTEST_LOGS" || exit 1

cache=${TOPOTEST_BUILDCACHE:-default}
case "$cache" in
/*) ;;
*) cache=$TOPOTEST_VM_DIR/buildcache/$cache ;;
esac
mkdir -p "$cache"
cache=$(readlink -f "$cache")
reserve_dir 5 "$cache" "build cache" make || exit 1
# The guest empties a build cache of another userland. A directory is a
# build cache when it carries the userland stamp the guest writes, or
# when it is empty: one with other files is never used, nothing in it
# is removed.
if [ ! -e "$cache/.topotest-userland" ] && [ -n "$(ls -A "$cache")" ]; then
	echo "topotest-vm: $cache holds files but is no build cache of the topotest VM, use a new or empty directory" >&2
	exit 1
fi

# The tree first, then always the file list of exactly that tree: the
# build syncs these files, a list of another tree would build that one.
TOPOTEST_FRR=$(readlink -f "${TOPOTEST_FRR:-$(git rev-parse --show-toplevel)}")
if [ "${TOPOTEST_VM_RAW:-0}" != 1 ]; then
	tree_files "$TOPOTEST_FRR" "$TOPOTEST_LOGS/git-ls-files" || exit 1
fi

# Guest size. The default RAM follows the pytest worker count, an ASAN
# topotest worker needs about 3 GiB with the bigger EVPN topologies.
workers=1
prev=""
for a in "$@"; do
	case "$a" in
	-n[0-9]*) workers=${a#-n} ;;
	--numprocesses=*) workers=${a#*=} ;;
	*) case "$prev" in -n | --numprocesses) workers=$a ;; esac ;;
	esac
	prev=$a
done
case "$workers" in '' | *[!0-9]*) workers=1 ;; esac
mem=${TOPOTEST_VM_MEM:-$((4096 + 3072 * workers))}
cpus=${TOPOTEST_VM_CPUS:-$(nproc)}
[ -n "${TOPOTEST_VM_CPUS:-}" ] || [ "$cpus" -le 16 ] || cpus=16

# The boot timeout is ten times the boot time build.sh measured for
# this kernel, at least 60 s.
boot_timeout=60
if [ -r "$K/boot-seconds" ]; then
	t=$(awk '{ printf "%d", $1 * 10 + 1 }' "$K/boot-seconds")
	[ "$t" -le 60 ] || boot_timeout=$t
fi

mkdir -p "$TOPOTEST_VM_DIR/run"
run=$(mktemp -d "$TOPOTEST_VM_DIR/run/vm.XXXXXX")
state=$TOPOTEST_LOGS/.topotest-vm

# Stop the jobs that still run: only those bash has not reaped yet. A
# reaped job's number (QEMU after the wait below, a virtiofsd that exited
# with it) may name another process by now, and bash reaps its jobs alone.
# shellcheck disable=SC2317 # called by the EXIT trap
cleanup() {
	# shellcheck disable=SC2046 # one PID per word
	kill $(jobs -rp) 2>/dev/null || true
	wait 2>/dev/null || true
	rm -rf "$run"
}
trap cleanup EXIT

# The job file: environment and arguments for topotest-vm-init.
{
	for v in TOPOTEST_CLEAN TOPOTEST_VERBOSE TOPOTEST_DOC TOPOTEST_SANITIZER \
		TOPOTEST_VM_RAW; do
		printf 'export %s=%q\n' "$v" "${!v:-}"
	done
	printf 'set --'
	printf ' %q' "$@"
	printf '\n'
} > "$state/job"

# One virtiofsd per share, in a user namespace with the id map of
# idmap.sh, so ownership set in the guest is kept.
vm_idmap
virtiofsd() {
	local tag=$1 dir=$2 cache=$3
	shift 3
	unshare "${IDMAP[@]}" /usr/lib/virtiofsd \
		--socket-path="$run/$tag.sock" --shared-dir="$dir" \
		--sandbox=none --cache="$cache" --log-level=error \
		"$@" > "$state/virtiofsd-$tag.log" 2>&1 &
}
virtiofsd frr "$TOPOTEST_FRR" always --readonly
virtiofsd persist "$cache" auto
virtiofsd logs "$TOPOTEST_LOGS" auto

for tag in frr persist logs; do
	i=0
	while [ ! -S "$run/$tag.sock" ]; do
		i=$((i + 1))
		[ $i -le 100 ] || {
			echo "topotest-vm: virtiofsd for $tag did not start:" >&2
			cat "$state/virtiofsd-$tag.log" >&2
			exit 1
		}
		sleep 0.05
	done
done

fsdev=()
for tag in frr persist logs; do
	fsdev+=(-chardev "socket,id=fs-$tag,path=$run/$tag.sock"
		-device "vhost-user-fs-pci,chardev=fs-$tag,tag=$tag")
done

echo "topotest-vm: kernel $kver ($K), ${mem} MiB, $cpus vCPUs, logs $TOPOTEST_LOGS"
echo "topotest-vm: root shell in the guest: socat -,raw,echo=0 UNIX-CONNECT:$run/debug.sock"
echo "$run/debug.sock" > "$state/debug-socket"

# QEMU puts the temporary overlay of the snapshot=on root disk into
# TMPDIR, keep it on disk next to the VM.
coproc QEMU {
	TMPDIR=$run exec qemu-system-x86_64 \
		-name topotest-vm -machine q35,accel=kvm -cpu host \
		-smp "$cpus" -m "$mem" \
		-object "memory-backend-memfd,id=mem,size=${mem}M,share=on" \
		-numa node,memdev=mem \
		-kernel "$K/vmlinuz" -initrd "$K/initramfs.img" \
		-append "console=ttyS0 panic=-1 loglevel=4 mitigations=off topotest.userland=$userland" \
		-drive "file=$OUT/rootfs.img,if=virtio,format=raw,snapshot=on,cache=unsafe" \
		"${fsdev[@]}" \
		-device virtio-serial-pci -chardev stdio,id=job,signal=off \
		-device virtconsole,chardev=job \
		-chardev "socket,id=debug,path=$run/debug.sock,server=on,wait=off" \
		-device virtconsole,chardev=debug \
		-serial "file:$state/console.log" \
		-device virtio-balloon-pci,free-page-reporting=on \
		-nodefaults -display none -monitor none -no-reboot \
		-nic none -pidfile "$run/qemu.pid" 2>&1
}
# shellcheck disable=SC2153 # set by coproc
qemu_pid=$QEMU_PID
exec 7<&"${QEMU[0]}"

# Pass the output through, and stop the VM when it is not up in time.
ready=0
deadline=$((SECONDS + boot_timeout))
while [ "$ready" = 0 ]; do
	left=$((deadline - SECONDS))
	[ $left -gt 0 ] || break
	IFS= read -r -t "$left" line <&7 || {
		[ $? -gt 128 ] || ready=eof
		break
	}
	printf '%s\n' "$line"
	case "$line" in
	TOPOTEST-VM-READY*) ready=1 ;;
	esac
done
if [ $ready = eof ]; then
	echo "topotest-vm: QEMU stopped before the guest was ready, see $state/console.log" >&2
	exit 125
fi
if [ $ready = 0 ]; then
	echo "topotest-vm: guest not ready after ${boot_timeout}s, see $state/console.log" >&2
	exit 124
fi
cat <&7 || true
wait "$qemu_pid" || true

reserved 4 "$TOPOTEST_LOGS" || {
	echo "topotest-vm: $TOPOTEST_LOGS was replaced during the run, its result is not this job's" >&2
	exit 125
}
if [ -r "$state/rc" ]; then
	exit "$(cat "$state/rc")"
fi
echo "topotest-vm: the guest stopped without a result, see $state/console.log" >&2
exit 125
