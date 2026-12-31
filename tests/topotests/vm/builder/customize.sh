#!/bin/bash
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# Runs inside the rootfs chroot during mmdebstrap. Installs what
# tests/topotests/Dockerfile installs beyond Debian packages, from the
# verified downloads in /tmp/vm-build, and the VM guest init.

set -eux -o pipefail

B=/tmp/vm-build
# shellcheck source=/dev/null
. "$B/pins.conf"
export LC_ALL=C.UTF-8

# libyang, built as in the Dockerfile
mkdir -p /tmp/libyang
tar xzf "$B/libyang-6.4.13.tar.gz" -C /tmp/libyang --strip-components=1
cmake -S /tmp/libyang -B /tmp/libyang/build -DCMAKE_INSTALL_PREFIX=/usr \
	-DCMAKE_BUILD_TYPE=Release -DENABLE_TESTS=OFF
make -C /tmp/libyang/build -j "${BUILD_JOBS:-$(nproc)}" install
ldconfig
rm -rf /tmp/libyang

# rtrlib with ASPA for bgpd's rpki module, which Debian's 0.8.0 lacks.
# Only the library, its headers and its pkg-config file are kept.
rtrlib=de65985c782ee747bf21a250f9565f019b70d766
mkdir -p /tmp/rtrlib
tar xzf "$B/rtrlib-$rtrlib.tar.gz" -C /tmp/rtrlib --strip-components=1
cmake -S /tmp/rtrlib -B /tmp/rtrlib/build -DCMAKE_INSTALL_PREFIX=/usr/local \
	-DCMAKE_INSTALL_LIBDIR=lib -DCMAKE_BUILD_TYPE=Release
make -C /tmp/rtrlib/build -j "${BUILD_JOBS:-$(nproc)}"
make -C /tmp/rtrlib/build install DESTDIR=/tmp/rtrlib/root
cp -r --preserve=links /tmp/rtrlib/root/usr/local/include /tmp/rtrlib/root/usr/local/lib /usr/local/
echo "$rtrlib" > /usr/local/lib/rtrlib.commit
ldconfig
rm -rf /tmp/rtrlib

# keepalived, the VRRP speaker beside vrrpd in the tests: VRRP only.
# Only the program is kept, no service and no configuration: a test
# starts it with its own file.
mkdir -p /tmp/keepalived
tar xzf "$B/keepalived-2.4.3.tar.gz" -C /tmp/keepalived --strip-components=1
(
	cd /tmp/keepalived
	./autogen.sh
	./configure --prefix=/usr/local --sysconfdir=/etc --disable-lvs \
		--disable-iptables --disable-nftables --disable-track-process \
		--disable-systemd
	make -j "${BUILD_JOBS:-$(nproc)}"
	make install DESTDIR=/tmp/keepalived/root
)
install -m 755 /tmp/keepalived/root/usr/local/sbin/keepalived /usr/local/sbin/keepalived
echo "v2.4.3 53701f5648fb457fce5c3417fd309f286fbd1335" > /usr/local/lib/keepalived.commit
rm -rf /tmp/keepalived

# pytest, pytest-xdist, scapy, xmltodict at the versions of the docker
# image, and pytest-asyncio, which pytest.ini configures (asyncio_mode)
# and munet's test fixtures import. Every file checked against its hash.
python3 -m pip install --break-system-packages --no-cache-dir \
	--require-hashes --no-deps --ignore-installed \
	-r "$B/requirements-topotests.txt"

# ExaBGP 4 at the Dockerfile's commit for the existing tests
python3 -m pip install --break-system-packages --no-cache-dir \
	--no-deps --no-build-isolation \
	"$B/exabgp-0659057837cd6c6351579e9f0fa47e9fb7de7311.tar.gz"

# ExaBGP 6 with its own Python 3.12 in /opt/exabgp6, as in the Dockerfile
tar xzf "$B/uv-0.13.10-x86_64-unknown-linux-gnu.tar.gz" -C /tmp
install -m 755 /tmp/uv-x86_64-unknown-linux-gnu/uv /usr/local/bin/uv
rm -rf /tmp/uv-x86_64-unknown-linux-gnu
export UV_CACHE_DIR=/tmp/uv-cache UV_PYTHON_INSTALL_DIR=/opt/python
uv venv --python "$EXABGP6_PYTHON" /opt/exabgp6
uv pip install --python /opt/exabgp6/bin/python --require-hashes \
	-r "$B/requirements-exabgp6-build.txt"
uv pip install --python /opt/exabgp6/bin/python --no-deps \
	--no-build-isolation \
	"$B/exabgp-dd95677b7ecc2f2818227b858439a13240cc9ca2.tar.gz"
rm -rf /tmp/uv-cache

# The three MIBs the Dockerfile takes from frr-mibs over the ones
# snmp-mibs-downloader installs. The iana and ietf directories below
# /usr/share/snmp/mibs link to /var/lib/mibs.
mkdir -p /tmp/frr-mibs
tar xzf "$B/frr-mibs-6b3a86c53255f76161b13fbcd3979776c90e1e32.tar.gz" \
	-C /tmp/frr-mibs --strip-components=1
install -m 644 /tmp/frr-mibs/iana/IANA-IPPM-METRICS-REGISTRY-MIB /usr/share/snmp/mibs/iana/
install -m 644 /tmp/frr-mibs/ietf/SNMPv2-PDU /tmp/frr-mibs/ietf/IPATM-IPMC-MIB \
	/usr/share/snmp/mibs/ietf/
rm -rf /tmp/frr-mibs
# MIBs of the downloader's set that import modules the set lacks (IANA
# and IEEE ones). The topotests load every MIB (mibs +ALL) and parse the
# tools' output with stderr, where the parser reports each of these.
# VM-MIB (RFC 7666), ENERGY-OBJECT-MIB (7460), ENERGY-OBJECT-CONTEXT-MIB
# (7461), OLSRv2-MIB (7184), SMF-MIB (7367), BFD-STD-MIB (7331),
# TRILL-OAM-MIB (7784), and POWER-ATTRIBUTES-MIB (7460), which imports
# ENERGY-OBJECT-MIB.
for m in VM-MIB ENERGY-OBJECT-MIB ENERGY-OBJECT-CONTEXT-MIB OLSRv2-MIB \
	SMF-MIB BFD-STD-MIB TRILL-OAM-MIB POWER-ATTRIBUTES-MIB; do
	rm /var/lib/mibs/ietf/$m
done
# Every MIB must load without a message, or the SNMP suites read the
# parser's messages as values. The check keeps its state out of the
# image, its cert_indexes exists so that only the parser speaks.
mkdir -p /tmp/mibcheck/cert_indexes
mibcheck=$(SNMP_PERSISTENT_DIR=/tmp/mibcheck \
	snmptranslate -m ALL -On SNMPv2-MIB::sysDescr.0 2>&1 >/dev/null)
rm -rf /tmp/mibcheck
if [ -n "$mibcheck" ]; then
	echo "F: the MIBs do not load cleanly:" >&2
	echo "$mibcheck" >&2
	exit 1
fi

# Users and core dump limits as in the Dockerfile
groupadd -r -g 92 frr
groupadd -r -g 85 frrvty
useradd -c "FRRouting suite" -d /var/run/frr -g frr -G frrvty -r \
	-s /sbin/nologin frr
useradd -d /var/run/exabgp/ -s /bin/false exabgp
cat >> /etc/security/limits.conf <<'EOF'

* soft core unlimited
root soft core unlimited
* hard core unlimited
root hard core unlimited
EOF

# The docker image has no OVS database, openvswitch.sh creates it at
# start. The package's postinst made one with a random system id.
rm -f /etc/openvswitch/conf.db /etc/openvswitch/.conf.db.~lock~ \
	/etc/openvswitch/system-id.conf

# VM specifics: mount points of the shares, guest init, host name. The
# VM has no network, root logs in without a password (the consoles
# start a root shell anyway).
mkdir -p /root/host-frr /root/persist /usr/lib/modules
# The guest scripts, as listed in guest-sum.sh
install -m 755 "$B/guest/topotest-vm-init" /usr/local/sbin/topotest-vm-init
install -m 755 "$B/guest/topotest-vm-job" /usr/local/sbin/topotest-vm-job
sed -i 's/^root:[^:]*:/root::/' /etc/shadow
echo topotest-vm > /etc/hostname
cat > /etc/hosts <<'EOF'
127.0.0.1	localhost
127.0.1.1	topotest-vm
::1		localhost ip6-localhost ip6-loopback
ff02::1		ip6-allnodes
ff02::2		ip6-allrouters
EOF

# Files that differ between otherwise identical builds: logs, caches,
# byte code compiled during the build (Python writes it again at run
# time), uv's install timestamp, and the info index, whose entry order
# follows the order the install-info triggers ran in.
rm -f /var/log/*.log /var/log/apt/*.log /var/cache/ldconfig/aux-cache
find /usr/lib/python3 /usr/local/lib/python3* /opt/exabgp6 \
	-name '*.pyc' -newermt "@$SOURCE_DATE_EPOCH" -delete 2>/dev/null || true
find /opt/python /opt/exabgp6 -name __pycache__ -prune -exec rm -rf {} +
for f in /opt/exabgp6/lib/python3.12/site-packages/*.dist-info/uv_cache.json; do
	[ -e "$f" ] || continue
	sed -i "\#/uv_cache.json,#d" "$(dirname "$f")/RECORD"
	rm -f "$f"
done
rm -f /usr/share/info/dir /usr/share/info/dir.old
find /usr/share/info -name '*.info*' | LC_ALL=C sort | while read -r f; do
	install-info "$f" /usr/share/info/dir 2>/dev/null || true
done
