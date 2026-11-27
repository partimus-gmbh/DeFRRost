#!/bin/bash
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# Runs inside the pinned builder container started by build.sh.
# Mounts: /vm (tests/topotests/vm, read-only), /dl (verified downloads,
# read-only), /out (outputs), /aptcache (apt archive cache).
# Environment: OWNER (uid:gid for the outputs), BUILD_ROOTFS (0 or 1),
# KERNELS (names of kernels/*.lock to prepare).

set -Eeu -o pipefail
trap 'echo "F: builder failed at line $LINENO: $BASH_COMMAND" >&2' ERR
trap 'chown -R "$OWNER" /out /aptcache' EXIT

# shellcheck source=/dev/null
. /vm/pins.conf

d=$DEBIAN_SNAPSHOT
SOURCE_DATE_EPOCH=$(date -u -d "${d:0:4}-${d:4:2}-${d:6:2} ${d:9:2}:${d:11:2}:${d:13:2}" +%s)
export SOURCE_DATE_EPOCH
MIRROR="http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}"
export DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8

log() { echo "=> builder: $*"; }

log "builder apt sources from snapshot ${DEBIAN_SNAPSHOT}"
rm -f /etc/apt/sources.list.d/* /etc/apt/sources.list
echo "deb [check-valid-until=no] ${MIRROR} ${DEBIAN_SUITE} main" > /etc/apt/sources.list
apt-get -q -o Acquire::Check-Valid-Until=false update
apt-get -q install -y --no-install-recommends \
	mmdebstrap e2fsprogs libarchive13t64 busybox-static kmod zstd xz-utils \
	cpio gzip

# Package versions of the builder itself, for the manifest.
mkdir -p /out/manifest
dpkg-query -W -f '${Package} ${Version}\n' | LC_ALL=C sort > /out/manifest/builder-packages.txt

build_rootfs() {
	local pkgs work
	pkgs=$(sed -e 's/#.*//' -e '/^[[:space:]]*$/d' /vm/packages.txt | paste -sd, -)
	work=/out/.rootfs-work
	rm -rf "$work"
	mkdir -p "$work/stage" /aptcache

	# Inputs for customize.sh inside the chroot
	cp -a /vm/builder/customize.sh /vm/guest /vm/pins.conf \
		/vm/requirements-topotests.txt /vm/requirements-exabgp6-build.txt \
		"$work/stage/"
	while read -r file _; do
		case "$file" in "" | "#"*) continue ;; esac
		cp "/dl/$file" "$work/stage/"
	done < /vm/inputs.lock

	log "mmdebstrap ${DEBIAN_SUITE} at ${DEBIAN_SNAPSHOT} (SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH})"
	# The hooks are expanded by mmdebstrap, which passes the root as $1.
	# shellcheck disable=SC2016
	mmdebstrap --mode=root --variant=apt --format=tar \
		--aptopt='Acquire::Check-Valid-Until "false"' \
		--aptopt='APT::Install-Recommends "true"' \
		--include="$pkgs" \
		--skip=download/empty \
		--setup-hook='mkdir -p "$1/var/cache/apt/archives"' \
		--setup-hook='find /aptcache -maxdepth 1 -name "*.deb" -exec cp -a -t "$1/var/cache/apt/archives/" {} +' \
		--customize-hook='find "$1/var/cache/apt/archives" -maxdepth 1 -name "*.deb" -exec cp -a -t /aptcache/ {} +' \
		--customize-hook='rm -f "$1"/var/cache/apt/archives/*.deb' \
		--customize-hook='touch -d "@$SOURCE_DATE_EPOCH" "$1/var/cache/apt/archives/partial"' \
		--customize-hook="mkdir -p \"\$1/tmp/vm-build\" && cp -a $work/stage/. \"\$1/tmp/vm-build/\"" \
		--customize-hook='chroot "$1" /bin/bash /tmp/vm-build/customize.sh' \
		--customize-hook='rm -rf "$1/tmp/vm-build"' \
		--customize-hook='chroot "$1" dpkg-query -W -f "\${Package} \${Version}\n" | LC_ALL=C sort > /out/manifest/rootfs-packages.txt' \
		"$DEBIAN_SUITE" "$work/rootfs.tar" \
		"deb [check-valid-until=no] ${MIRROR} ${DEBIAN_SUITE} main"

	log "ext4 image from the rootfs tarball"
	rm -f /out/rootfs.img
	truncate -s 12G "$work/rootfs.img"
	E2FSPROGS_FAKE_TIME=$SOURCE_DATE_EPOCH mke2fs -q -F -t ext4 \
		-L topotest-root -U 6f0e5e4c-3d2a-4c55-9b39-7e1d0c0ffee0 \
		-E hash_seed=0e9b6c1d-1f43-4c4a-a7c4-0c5d2f6a7b81,root_owner=0:0,lazy_itable_init=0,lazy_journal_init=0 \
		-d "$work/rootfs.tar" "$work/rootfs.img"
	sha256sum "$work/rootfs.tar" | sed "s#$work/##" > /out/manifest/rootfs.tar.sha256
	mv "$work/rootfs.img" /out/rootfs.img
	# Kept to compare two builds (e.g. with diffoscope)
	mv "$work/rootfs.tar" /out/rootfs.tar
	rm -rf "$work"
}

# Resolve a module name to its file below the modules dir, or nothing
# when it is built in. Fails when the kernel has it neither way.
modfile() {
	local dir=$1 name=$2 n
	n=${name//-/_}
	awk -F: -v n="$n" '{
		f = $1; sub(/.*\//, "", f); sub(/\.ko(\.(xz|zst|gz))?$/, "", f)
		gsub(/-/, "_", f)
		if (f == n) { print $1; exit }
	}' "$dir/modules.dep"
}

moddeps() {
	awk -F: -v m="$2" '$1 == m { print $2; exit }' "$1/modules.dep"
}

isbuiltin() {
	local n=${2//-/_}
	sed -e 's#.*/##' -e 's/\.ko$//' -e 's/-/_/g' "$1/modules.builtin" | grep -qx "$n"
}

# Emit the dependency closure of a module file, dependencies first.
modclosure() {
	local dir=$1 rel=$2 dep
	case " $seen " in *" $rel "*) return ;; esac
	seen="$seen $rel"
	for dep in $(moddeps "$dir" "$rel"); do
		modclosure "$dir" "$dep"
	done
	echo "$rel"
}

build_kernel() {
	local name=$1 lock=/vm/kernels/$1.lock K x moddir kver rel m seen ird
	K=/out/kernels/$name
	x=$K/.extract
	rm -rf "$K"
	mkdir -p "$x"
	log "kernel $name: unpack"
	while read -r file _; do
		case "$file" in "" | "#"*) continue ;; esac
		dpkg-deb -x "/dl/$file" "$x"
	done < "$lock"

	moddir=$(find "$x/lib/modules" "$x/usr/lib/modules" -mindepth 1 -maxdepth 1 -type d 2>/dev/null || true)
	if [ -z "$moddir" ] || [ "$(echo "$moddir" | wc -l)" != 1 ]; then
		echo "F: kernel $name: expected one modules dir, got: $moddir" >&2
		exit 1
	fi
	kver=$(basename "$moddir")
	cp "$x/boot/vmlinuz-$kver" "$K/vmlinuz"
	cp "$x/boot/config-$kver" "$K/config"
	echo "$kver" > "$K/release"
	mkdir -p "$K/modroot/lib/modules"
	mv "$moddir" "$K/modroot/lib/modules/$kver"
	rm -rf "$x"
	depmod -b "$K/modroot" "$kver"

	log "kernel $name: initramfs for $kver"
	ird=$K/.initramfs
	mkdir -p "$ird"/{bin,dev,proc,sys,newroot,lib/modules}
	cp /bin/busybox "$ird/bin/busybox"
	for a in sh mount umount insmod switch_root mkdir cat echo sleep uname grep findfs sed; do
		ln -s busybox "$ird/bin/$a"
	done
	cp /vm/builder/initramfs-init "$ird/init"
	chmod 755 "$ird/init"
	seen=""
	: > "$ird/modules.order"
	for m in virtio_pci virtio_blk virtio_scsi sd_mod virtio_console virtio_balloon ext4 virtiofs overlay; do
		rel=$(modfile "$K/modroot/lib/modules/$kver" "$m")
		if [ -z "$rel" ]; then
			isbuiltin "$K/modroot/lib/modules/$kver" "$m" || {
				echo "F: kernel $name: $m is neither a module nor built in" >&2
				exit 1
			}
			continue
		fi
		modclosure "$K/modroot/lib/modules/$kver" "$rel" >> "$ird/modules.order"
	done
	# modclosure prints each module once per call chain, keep the first
	awk '!s[$0]++' "$ird/modules.order" > "$ird/modules.order.new"
	: > "$ird/modules.order"
	while read -r rel; do
		m=$(basename "$rel")
		m=${m%%.ko*}
		case "$rel" in
		*.ko.zst) zstd -q -d -c "$K/modroot/lib/modules/$kver/$rel" > "$ird/lib/modules/$m.ko" ;;
		*.ko.xz) xz -d -c "$K/modroot/lib/modules/$kver/$rel" > "$ird/lib/modules/$m.ko" ;;
		*.ko.gz) gzip -d -c "$K/modroot/lib/modules/$kver/$rel" > "$ird/lib/modules/$m.ko" ;;
		*.ko) cp "$K/modroot/lib/modules/$kver/$rel" "$ird/lib/modules/$m.ko" ;;
		esac
		echo "$m" >> "$ird/modules.order"
	done < "$ird/modules.order.new"
	rm "$ird/modules.order.new"
	find "$ird" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
	(cd "$ird" && find . -print0 | LC_ALL=C sort -z |
		cpio --quiet -o -0 -H newc --reproducible -R 0:0 | gzip -9n) > "$K/initramfs.img"
	rm -rf "$ird"
	(cd "$K" && sha256sum vmlinuz initramfs.img config) > "/out/manifest/kernel-$name.sha256"
}

# The self-contained disk for runners without shares (pve.sh): the
# rootfs with the modules of every kernel in /out/kernels.
build_disk() {
	local work=/out/.disk-work k kver
	[ -r /out/rootfs.tar ] || return 0
	log "disk image with the modules of all kernels"
	rm -rf "$work"
	mkdir -p "$work"
	cp /out/rootfs.tar "$work/disk.tar"
	for k in /out/kernels/*/; do
		kver=$(cat "$k/release")
		tar -C "$k/modroot" --sort=name --mtime="@$SOURCE_DATE_EPOCH" \
			--owner=0 --group=0 --numeric-owner --format=gnu \
			--transform 's,^\./lib/,./usr/lib/,' \
			-cf "$work/mod.tar" "./lib/modules/$kver"
		tar -A -f "$work/disk.tar" "$work/mod.tar"
	done
	# Read-only on Proxmox VE: the content plus room for the ext4
	# metadata is enough.
	truncate -s $(($(stat -c %s "$work/disk.tar") * 5 / 4 + 512 * 1024 * 1024)) "$work/disk.img"
	E2FSPROGS_FAKE_TIME=$SOURCE_DATE_EPOCH mke2fs -q -F -t ext4 \
		-L topotest-root -U 6f0e5e4c-3d2a-4c55-9b39-7e1d0c0ffee1 \
		-E hash_seed=0e9b6c1d-1f43-4c4a-a7c4-0c5d2f6a7b82,root_owner=0:0,lazy_itable_init=0,lazy_journal_init=0 \
		-d "$work/disk.tar" "$work/disk.img"
	mv "$work/disk.img" /out/disk.img
	rm -rf "$work"
	(cd /out && sha256sum disk.img) > /out/manifest/disk.img.sha256
}

if [ "${BUILD_ROOTFS:-1}" = 1 ]; then
	build_rootfs
fi
for k in ${KERNELS:-}; do
	build_kernel "$k"
done
build_disk

log "done"
