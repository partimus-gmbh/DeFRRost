#!/bin/bash
# SPDX-License-Identifier: MIT
#
# Copyright 2018 Network Device Education Foundation, Inc. ("NetDEF")

set -e

# Load shared functions
CDIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. $CDIR/funcs.sh

#
# Script begin
#

# The build directory is kept between runs and may have been built from
# another tree. make decides by modification times, so the sync gives a
# file the time it arrives when its content changed, never the time of
# the tree it comes from (an older tree would keep the newer objects),
# and removes the files the tree no longer has. A build that did not
# finish (a stopped VM, a killed container) may have left truncated
# objects with fresh times, then the directory starts over.
SYNC_FORMAT=content-v1

if [ "${TOPOTEST_CLEAN}" != "0" ]; then
	log_info "Cleaning FRR builddir..."
	rm -rf $FRR_BUILD_DIR &> /dev/null
elif [ -e "$FRR_BUILD_DIR" ]; then
	if [ "$(cat "$FRR_BUILD_DIR/.topotest-sync" 2>/dev/null)" != "$SYNC_FORMAT" ]; then
		log_info "FRR builddir from an older sync, building from scratch..."
		rm -rf $FRR_BUILD_DIR &> /dev/null
	elif [ -e "$FRR_BUILD_DIR/.topotest-building" ]; then
		log_info "The last build did not finish, building from scratch..."
		rm -rf $FRR_BUILD_DIR &> /dev/null
	fi
fi

log_info "Syncing FRR source with host..."
mkdir -p $FRR_BUILD_DIR
if [ -r "$FRR_BUILD_DIR/.topotest-files" ]; then
	comm -z -23 <(sort -z "$FRR_BUILD_DIR/.topotest-files") <(sort -z /tmp/git-ls-files) |
		(cd "$FRR_BUILD_DIR" && xargs -0 -r rm -f --)
fi
# -rlpgoD is -a without -t, --checksum compares content
rsync -rlpgoD --checksum --delete-missing-args --info=progress2 \
	--from0 --files-from=/tmp/git-ls-files \
	--chown root:root \
	$FRR_HOST_DIR/. $FRR_BUILD_DIR/
cp /tmp/git-ls-files "$FRR_BUILD_DIR/.topotest-files"
echo "$SYNC_FORMAT" > "$FRR_BUILD_DIR/.topotest-sync"

cd "$FRR_BUILD_DIR" || \
	log_fatal "failed to find frr directory"
touch .topotest-building

if [ "${TOPOTEST_VERBOSE}" != "0" ]; then
	exec 3>&1
else
	exec 3>/dev/null
fi

# Libraries the image lacks, shipped with the job (TOPOTEST_USR_LOCAL of
# pve.sh). Their checksums are part of the configure stamp, so a build
# cache configured without them (or with others) is configured again.
USR_LOCAL=
for t in "$FRR_HOST_DIR"/.topotest-usr-local/*.tar.gz; do
	[ -e "$t" ] || continue
	log_info "Unpacking $(basename "$t") under /usr/local..."
	tar -xzf "$t" -C /usr/local --no-same-owner || \
		log_fatal "failed to unpack $t"
	USR_LOCAL+="$(sha256sum < "$t" | cut -d' ' -f1) "
done
[ -z "$USR_LOCAL" ] || ldconfig

log_info "Building FRR..."

# configure is generated and stays in the build cache. One made from another
# tree's configure.ac can name inputs this tree does not have, so it is made
# again whenever its sources differ from the ones it was made from.
BOOTSTRAP_STAMP="$(cat configure.ac m4/*.m4 2>/dev/null | sha256sum | cut -d' ' -f1)"
BOOTSTRAPPED=
if [ ! -e configure ] || [ "$(cat .topotest-bootstrap 2>/dev/null)" != "${BOOTSTRAP_STAMP}" ]; then
	bash bootstrap.sh >&3 || \
		log_fatal "failed to bootstrap configuration"
	printf '%s' "${BOOTSTRAP_STAMP}" > .topotest-bootstrap
	BOOTSTRAPPED=1
fi

if [ "${TOPOTEST_DOC}" != "0" ]; then
	EXTRA_CONFIGURE+=" --enable-doc "
else
	EXTRA_CONFIGURE+=" --disable-doc "
fi

if [ "${TOPOTEST_SANITIZER}" != "0" ]; then
	export CC="gcc"
	export CFLAGS="-O1 -g -fsanitize=address -fno-omit-frame-pointer"
	export LDFLAGS="-g -fsanitize=address -ldl"
fi

CONFIGURE_ARGS=(
	--enable-dev-build
	--with-moduledir=/usr/lib/frr/modules
	--prefix=/usr
	--sysconfdir=/etc
	--localstatedir=/var
	--sbindir=/usr/lib/frr
	--enable-multipath=256
	--enable-fpm
	--enable-rpki
	--enable-snmp
	--enable-grpc
	--enable-scripting
	--enable-sharpd
	--enable-mgmtd-test-be-client
	$EXTRA_CONFIGURE
	--with-pkg-extra-version=-topotests
)

# A build cache configured with other options is configured again, so a
# changed option list never runs with the binaries of the old one.
CONFIGURE_STAMP="$(printf '%s\n' "${CONFIGURE_ARGS[@]}" "CC=${CC}" "CFLAGS=${CFLAGS}" "LDFLAGS=${LDFLAGS}" "usr-local=${USR_LOCAL}")"

if [ ! -e Makefile ] || [ -n "${BOOTSTRAPPED}" ] || [ "$(cat .topotest-configure 2>/dev/null)" != "${CONFIGURE_STAMP}" ]; then
	if [ "${TOPOTEST_SANITIZER}" != "0" ]; then
		touch .address_sanitizer
	else
		rm -f .address_sanitizer
	fi

	bash configure >&3 "${CONFIGURE_ARGS[@]}" || \
		log_fatal "failed to configure the sources"
	printf '%s' "${CONFIGURE_STAMP}" > .topotest-configure
fi

# if '.address_sanitizer' file exists it means we are using address sanitizer.
if [ -f .address_sanitizer ]; then
	make -C lib CFLAGS="-g -O2" LDFLAGS="-g" clippy >&3
fi

make -j$(cpu_count) >&3 || \
	log_fatal "failed to build the sources"

make install >/dev/null || \
	log_fatal "failed to install frr"

rm -f .topotest-building
