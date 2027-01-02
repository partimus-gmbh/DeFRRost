#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What a writer can leave in the flood entries of a VXLAN device to know them
again. The kernel keeps no protocol of them. It keeps the flags, once for all
addresses of a VNI: "sticky router" can be put onto an entry in place, it is
told and read with each address, and broadcast goes where it went before.
"extern_learn" does not take over an entry that was written without it. An append
without the flags takes them from all addresses, and the kernel tells of the one
that was appended alone. An entry is found while the table grows. No daemon runs
here.
"""

import json

import pytest
from lib.topogen import Topogen

pytestmark = [pytest.mark.zebra]

ZERO = "00:00:00:00:00:00"
FIRST, SECOND, THIRD = "10.0.0.2", "10.0.0.3", "10.0.0.4"
PAIR = "sticky router"

BROADCAST = """
import socket
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind(("vx", 0))
for _ in range(5):
    s.send(b"\\xff" * 6 + b"\\x02" + b"\\0" * 5 + b"\\x88\\xb5" + b"\\0" * 46)
"""

# entries of 100 VNIs are deleted and written while those of 60,000 others come
GROWS = """
cd "$(mktemp -d)" || exit 1
row() { echo "fdb $1 00:00:00:00:00:00 dev vx dst $2 src_vni $3 self $4"; }
for vni in $(seq 1001 61000); do row append 10.0.0.2 $vni permanent; done > adds
for vni in $(seq 100); do row append 10.0.0.3 $vni permanent; done > fixed
for round in $(seq 20); do
    for vni in $(seq 100); do row del 10.0.0.3 $vni; done
    cat fixed
done > again
bridge -batch fixed || exit 1
{ bridge -batch adds; echo $? > written; } &
rounds=0
until [ -s written ]; do
    bridge -force -batch again || exit 1
    rounds=$((rounds + 1))
done
wait
[ "$(cat written)" = 0 ] || exit 1
echo $rounds
"""


@pytest.fixture(scope="module", name="r1")
def fixture_r1(request):
    tgen = Topogen(lambda tgen: tgen.add_router("r1"), request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    # the kernel's own IPv6 frames would be counted with the test's
    r1.cmd_raises("sysctl -w net.ipv6.conf.default.disable_ipv6=1")
    r1.cmd_raises("ip link add und type dummy")
    r1.cmd_raises("ip addr add 10.0.0.1/24 dev und")
    r1.cmd_raises("ip link set und up")
    yield r1
    tgen.stop_topology()


@pytest.fixture(name="vni", params=["external", "own"])
def fixture_vni(r1, request):
    "The device vx, for all VNIs or for the VNI 100, and how a row names that."
    form = "external" if request.param == "external" else "id 100"
    r1.cmd_raises(
        "ip link add vx type vxlan %s dstport 4789 local 10.0.0.1 nolearning" % form
    )
    r1.cmd_raises("ip link set vx up")
    yield " src_vni 100" if request.param == "external" else ""
    r1.cmd_raises("ip link del vx")


def append(r1, vni, address, flags=""):
    r1.cmd_raises(
        "bridge fdb append %s dev vx dst %s%s self permanent %s"
        % (ZERO, address, vni, flags)
    )


def flags(r1):
    "The flags of the entry at each address."
    rows = json.loads(r1.cmd_raises("bridge -j fdb show dev vx"))
    return {
        row["dst"]: sorted(set(row["flags"]) - {"self"})
        for row in rows
        if row["mac"] == ZERO
    }


def test_the_pair_is_put_in_place(r1, vni):
    "An entry of two addresses without flags gets them by an append of one it has."
    append(r1, vni, FIRST)
    append(r1, vni, SECOND)
    assert flags(r1) == {FIRST: [], SECOND: []}
    append(r1, vni, FIRST, PAIR)
    assert flags(r1) == {FIRST: ["router", "sticky"], SECOND: ["router", "sticky"]}


def test_extern_learn_is_not(r1, vni):
    "The entry of a writer without extern_learn stays as it is."
    append(r1, vni, FIRST)
    append(r1, vni, FIRST, "extern_learn")
    assert flags(r1) == {FIRST: []}


def test_an_append_takes_the_pair_away(r1, vni):
    "One address is appended without the flags, and no address has them."
    append(r1, vni, FIRST, PAIR)
    append(r1, vni, SECOND, PAIR)
    append(r1, vni, THIRD)
    assert flags(r1) == {FIRST: [], SECOND: [], THIRD: []}


def test_broadcast_with_the_pair(r1):
    "Five frames for all go to both addresses, with the flags and without."
    r1.cmd_raises("ip link add vx type vxlan id 100 dstport 4789 local 10.0.0.1")
    r1.cmd_raises("ip link set vx addrgenmode none")
    r1.cmd_raises("ip link set vx up")

    def sent():
        "How many packets five frames are."
        read = "cat /sys/class/net/und/statistics/tx_packets"
        before = int(r1.cmd_raises(read))
        r1.cmd_raises("python3 -c '%s'" % BROADCAST)
        return int(r1.cmd_raises(read)) - before

    try:
        append(r1, "", FIRST)
        append(r1, "", SECOND)
        assert sent() == 10
        append(r1, "", FIRST, PAIR)
        assert flags(r1)[SECOND] == ["router", "sticky"]
        assert sent() == 10
    finally:
        r1.cmd_raises("ip link del vx")


def test_a_delete_finds_its_entry_while_the_table_grows(r1):
    """The kernel moves the entries to a larger table meanwhile, and says of none
    that is there that it is not: ENOENT to a delete can be believed."""
    r1.cmd_raises(
        "ip link add vx type vxlan external dstport 4789 local 10.0.0.1 nolearning"
    )
    try:
        assert int(r1.cmd_raises(GROWS)) > 0
        assert len(json.loads(r1.cmd_raises("bridge -j fdb show dev vx"))) == 60100
    finally:
        r1.cmd_raises("ip link del vx")
