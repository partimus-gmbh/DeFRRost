#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The devices of an L2 instance of zebra come in different orders, go one by one
and come back, move to another VLAN and to another bridge. Each way ends in the
same instance, and what is missing in between is the reason zebra shows.

r1's VNI 300 is on br3. Every test starts with it up and leaves it so.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from stand import (
    VLANS,
    LO,
    announced,
    bridge,
    bridge_row,
    expect,
    mac,
    map_vni,
    port,
    same_after_restart,
    serves,
    sh,
    single,
    stands,
    started,
    svi,
    vxlan,
    withdrawn,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

HOST = "00:00:5e:00:53:%02x"


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    tgen = started(request)
    yield tgen
    tgen.stop_topology()


@pytest.fixture(name="r1")
def fixture_r1(tgen):
    return tgen.gears["r1"]


@pytest.fixture(name="r2")
def fixture_r2(tgen):
    return tgen.gears["r2"]


def gone(router):
    "Every device of the instance goes."
    for dev in ("vxlan300", "vlan30", "h30", "br3"):
        router.run("ip link del %s" % dev)
    expect(withdrawn, router, 300)


def whole(router):
    gone(router)
    bridge(router, "br3")
    port(router, "h30", "br3", 30)
    svi(router, "br3", 30)
    vxlan(router, 300, "br3", 30)
    expect(serves, router, 300)


# the commands of each step the instance is made of
PIECES = {
    "bridge": [
        "ip link add br3 type bridge stp_state 0 vlan_filtering 1"
        " vlan_default_pvid 0 mcast_snooping 0",
        "ip link set br3 addrgenmode none",
        "ip link set br3 master RED",
        "bridge vlan add vid 30 dev br3 self",
    ],
    "bridge up": ["ip link set br3 up"],
    "device": [
        "ip link add vxlan300 type vxlan id 300 dstport 4789 local %s nolearning"
        % LO["r1"],
        "ip link set vxlan300 addrgenmode none",
    ],
    "device up": ["ip link set vxlan300 up"],
    "port": ["ip link set vxlan300 master br3"],
    "vlan": ["bridge vlan add vid 30 dev vxlan300 pvid untagged"],
    "svi": [
        "ip link add link br3 name vlan30 type vlan id 30",
        "ip link set vlan30 addrgenmode none",
    ],
    "svi vrf": ["ip link set vlan30 master RED"],
    "svi up": ["ip link set vlan30 up"],
}

ORDERS = {
    "bridge first": (
        "bridge, bridge up, device, port, vlan, device up, svi, svi vrf, svi up"
    ),
    "svi before the device": (
        "bridge, bridge up, svi, svi vrf, svi up, device, device up, port, vlan"
    ),
    "device first": (
        "device, device up, bridge, port, vlan, bridge up, svi, svi vrf, svi up"
    ),
    "vlan last": (
        "bridge, device, port, svi, svi vrf, device up, bridge up, svi up, vlan"
    ),
    "vrf last": (
        "bridge, bridge up, svi, svi up, device, port, vlan, device up, svi vrf"
    ),
    "everything up at the end": (
        "device, bridge, port, vlan, svi, svi vrf, device up, bridge up, svi up"
    ),
}


@pytest.mark.parametrize("order", list(ORDERS))
def test_order(r1, order):
    "Each order of the steps ends in the same instance."
    expect(serves, r1, 300)
    gone(r1)
    steps = [step.strip() for step in ORDERS[order].split(",")]
    assert sorted(steps) == sorted(PIECES), "each step once"
    try:
        for step in steps:
            sh(r1, *PIECES[step])
        expect(serves, r1, 300)
        expect(stands, r1, 300, vlan=30, bridge="br3", tenantVrf="RED")
        same_after_restart(r1, 300)
    finally:
        whole(r1)


# what goes, what brings it back, the reason zebra shows, None: the instance is up
PARTS = {
    "device down": (
        ["ip link set vxlan300 down"],
        ["ip link set vxlan300 up"],
        "vxlan-device-down",
    ),
    "device protodown": (
        ["ip link set vxlan300 protodown on"],
        ["ip link set vxlan300 protodown off"],
        "vxlan-device-down",
    ),
    "no bridge": (
        ["ip link set vxlan300 nomaster"],
        [
            "ip link set vxlan300 master br3",
            "bridge vlan add vid 30 dev vxlan300 pvid untagged",
        ],
        "no-bridge",
    ),
    "no vlan": (
        ["bridge vlan del vid 30 dev vxlan300"],
        ["bridge vlan add vid 30 dev vxlan300 pvid untagged"],
        "no-vlan",
    ),
    "svi down": (
        ["ip link set vlan30 down"],
        ["ip link set vlan30 up"],
        None,
    ),
    "svi in the default vrf": (
        ["ip link set vlan30 nomaster"],
        ["ip link set vlan30 master RED"],
        "vrf-mismatch",
    ),
}


@pytest.mark.parametrize("part", list(PARTS))
def test_part_lost_and_back(r1, part):
    """bgpd keeps an instance whose SVI is down, one that misses another part is
    withdrawn. With the part back it is as before."""
    lost, back, reason = PARTS[part]
    expect(serves, r1, 300)
    sh(r1, *lost)
    try:
        if reason:
            expect(stands, r1, 300, state="Down", downReason=reason, count=20)
            expect(withdrawn, r1, 300, count=20)
        else:
            expect(stands, r1, 300, tenantVrf="default", count=20)
        same_after_restart(r1, 300)
    finally:
        sh(r1, *back)
    expect(serves, r1, 300, count=30)
    same_after_restart(r1, 300)


@pytest.mark.parametrize("part", list(PARTS))
def test_reason(r1, part):
    "zebra shows which part an instance misses. Without an SVI it is up."
    lost, back, reason = PARTS[part]
    fields = {"state": "Down", "downReason": reason} if reason else {"state": "Up"}
    expect(serves, r1, 300)
    sh(r1, *lost)
    try:
        expect(stands, r1, 300, count=20, **fields)
    finally:
        sh(r1, *back)
    expect(serves, r1, 300)


def one_batch(router, *lines):
    "zebra can read the messages of all lines at once."
    sh(router, "printf '%s\\n' | ip -batch -" % "\\n".join(lines))


def test_port_leaves_and_is_back(r1, r2):
    """The VXLAN device leaves its bridge and is a port of it again before zebra
    has looked: the remote host has its row, which the kernel dropped."""
    expect(serves, r1, 300)
    sh(
        r2,
        "bridge fdb replace %s dev h30 master static vlan 30" % (HOST % 0x67),
    )
    expect(bridge_row, r1, "vxlan300", HOST % 0x67, [30])
    one_batch(r1, "link set vxlan300 nomaster", "link set vxlan300 master br3")
    sh(r1, "bridge vlan add vid 30 dev vxlan300 pvid untagged")
    expect(serves, r1, 300)
    expect(bridge_row, r1, "vxlan300", HOST % 0x67, [30], count=20)
    expect(mac, r1, 300, HOST % 0x67, "remote")


SINGLE = (
    "ip link add vxlan0 type vxlan dstport 4789 local %s nolearning external"
    % LO["r2"],
    "ip link set vxlan0 master br0 addrgenmode none",
    "bridge link set dev vxlan0 vlan_tunnel on learning off",
)


def gone_and_back(router, peer, dev, back):
    """The VXLAN device dev goes while VNI 300 serves on it: bgpd has no instance
    any more, zebra goes on. The device that back makes brings the instance back."""
    here, there = HOST % 0x68, HOST % 0x69
    expect(serves, router, 300)
    for each, address in ((router, here), (peer, there)):
        sh(each, "bridge fdb replace %s dev h30 master static vlan 30" % address)
    expect(mac, peer, 300, here, "remote")
    expect(bridge_row, router, dev, there, [30])
    sh(router, "ip link del " + dev)
    try:
        expect(withdrawn, router, 300, count=20)
        expect(mac, peer, 300, here, None, count=20)
        expect(stands, router, 300, vxlanInterface=None, count=20)
    finally:
        back()
    expect(serves, router, 300)
    expect(mac, peer, 300, here, "remote")
    expect(bridge_row, router, dev, there, [30])


def test_device_deleted(r1, r2):
    "The VXLAN device of one VNI is deleted and made anew."
    gone_and_back(r1, r2, "vxlan300", lambda: vxlan(r1, 300, "br3", 30))


def test_single_device_deleted(r1, r2):
    "The same with the device of many VNIs, all of its instances are back."

    def back():
        single(r2)
        for vni, vid in VLANS.items():
            sh(r2, "bridge vlan add vid %d dev vxlan0" % vid)
            map_vni(r2, vni, vid)
        sh(r2, "ip link set vxlan0 up")

    gone_and_back(r2, r1, "vxlan0", back)
    for vni in VLANS:
        expect(serves, r2, vni)


def test_svi_removed(r1):
    "The SVI is deleted and a new one comes late."
    expect(serves, r1, 300)
    sh(r1, "ip link del vlan30")
    try:
        expect(stands, r1, 300, svi=None, tenantVrf="default")
    finally:
        svi(r1, "br3", 30)
    expect(serves, r1, 300)
    same_after_restart(r1, 300)


def test_other_vlan(r1, r2):
    """The device of VNI 300 goes to another VLAN of its bridge: the local MACs
    of this VLAN are the instance's, the remote ones get their rows there. bgpd is
    told of no end, the device is in one of the two VLANs all the time."""
    expect(serves, r1, 300)
    deleted = announced(r1, "vni")["delete"]
    for router, index in ((r1, 0x61), (r2, 0x62)):
        sh(
            router,
            "bridge fdb replace %s dev h30 master static vlan 30" % (HOST % index),
        )
    expect(mac, r1, 300, HOST % 0x61, "local")
    expect(bridge_row, r1, "vxlan300", HOST % 0x62, [30])
    port(r1, "h31", "br3", 31)
    svi(r1, "br3", 31)
    sh(r1, "bridge fdb replace %s dev h31 master static vlan 31" % (HOST % 0x63))
    try:
        sh(
            r1,
            "bridge vlan add vid 31 dev vxlan300 pvid untagged",
            "bridge vlan del vid 30 dev vxlan300",
        )
        expect(serves, r1, 300, "vlan31")
        expect(mac, r1, 300, HOST % 0x61, None)
        expect(mac, r2, 300, HOST % 0x61, None)
        expect(mac, r2, 300, HOST % 0x63, "remote")
        expect(bridge_row, r1, "vxlan300", HOST % 0x62, [31])
        assert announced(r1, "vni")["delete"] == deleted
        same_after_restart(r1, 300)
    finally:
        sh(
            r1,
            "bridge vlan add vid 30 dev vxlan300 pvid untagged",
            "bridge vlan del vid 31 dev vxlan300",
            "ip link del vlan31",
            "ip link del h31",
        )
    expect(serves, r1, 300)


def test_other_bridge(r1, r2):
    """The same when the device goes to another bridge. The kernel tells a port that
    is in no bridge in between, so bgpd can be told of an end: behind the move the
    hosts of both VTEPs are right."""
    expect(serves, r1, 300)
    for router, index in ((r1, 0x64), (r2, 0x65)):
        sh(
            router,
            "bridge fdb replace %s dev h30 master static vlan 30" % (HOST % index),
        )
    expect(mac, r1, 300, HOST % 0x64, "local")
    expect(mac, r1, 300, HOST % 0x65, "remote")
    bridge(r1, "br4")
    port(r1, "h40", "br4", 40)
    svi(r1, "br4", 40)
    sh(r1, "bridge fdb replace %s dev h40 master static vlan 40" % (HOST % 0x66))
    try:
        sh(
            r1,
            "ip link set vxlan300 master br4",
            "bridge vlan add vid 40 dev vxlan300 pvid untagged",
        )
        expect(serves, r1, 300, "vlan40")
        expect(stands, r1, 300, bridge="br4", vlan=40)
        expect(mac, r2, 300, HOST % 0x64, None)
        expect(mac, r2, 300, HOST % 0x66, "remote")
        expect(bridge_row, r1, "vxlan300", HOST % 0x65, [40])
        same_after_restart(r1, 300)
    finally:
        sh(
            r1,
            "ip link set vxlan300 master br3",
            "bridge vlan add vid 30 dev vxlan300 pvid untagged",
            "ip link del vlan40",
            "ip link del h40",
            "ip link del br4",
        )
    expect(serves, r1, 300)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
