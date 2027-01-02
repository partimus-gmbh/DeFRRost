#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The devices of an L3 instance of zebra come in different orders, go one by one
and come back. Each way ends in the same instance, and what is missing in
between is the reason zebra shows.

r1's L3VNI 1000 is on br9. Every test starts with it up and leaves it so.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import config
from stand import (
    L3_VNI,
    LO,
    VLANS,
    bounce,
    bridge,
    expect,
    port,
    same_after_restart,
    serves,
    sh,
    stands,
    started,
    svi,
    vxlan,
    withdrawn,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]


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


ANYCAST = "00:00:5e:00:01:01"


def gone(router):
    "Every device of the instance goes."
    for dev in ("vxlan1000", "mv99", "vlan99", "h99", "br9"):
        router.run("ip link del %s" % dev)
    expect(withdrawn, router, L3_VNI)


def whole(router):
    gone(router)
    bridge(router, "br9")
    port(router, "h99", "br9", 99)
    svi(router, "br9", 99)
    vxlan(router, L3_VNI, "br9", 99)
    expect(serves, router, L3_VNI)


# the commands of each step the instance is made of
PIECES = {
    "bridge": [
        "ip link add br9 type bridge stp_state 0 vlan_filtering 1"
        " vlan_default_pvid 0 mcast_snooping 0",
        "ip link set br9 addrgenmode none",
        "ip link set br9 master RED",
        "bridge vlan add vid 99 dev br9 self",
    ],
    "bridge up": ["ip link set br9 up"],
    "device": [
        "ip link add vxlan1000 type vxlan id 1000 dstport 4789 local %s nolearning"
        % LO["r1"],
        "ip link set vxlan1000 addrgenmode none",
    ],
    "device up": ["ip link set vxlan1000 up"],
    "port": ["ip link set vxlan1000 master br9"],
    "vlan": ["bridge vlan add vid 99 dev vxlan1000 pvid untagged"],
    "svi": [
        "ip link add link br9 name vlan99 type vlan id 99",
        "ip link set vlan99 addrgenmode none",
    ],
    "svi vrf": ["ip link set vlan99 master RED"],
    "svi up": ["ip link set vlan99 up"],
    "macvlan": [
        "ip link add mv99 link vlan99 address %s type macvlan mode private" % ANYCAST,
        "ip link set mv99 addrgenmode none",
    ],
    "macvlan vrf": ["ip link set mv99 master RED"],
    "macvlan up": ["ip link set mv99 up"],
}


ORDERS = {
    "bridge first": (
        "bridge, bridge up, device, port, vlan, device up, svi, svi vrf, svi up,"
        " macvlan, macvlan vrf, macvlan up"
    ),
    "svi before the device": (
        "bridge, bridge up, svi, svi vrf, svi up, macvlan, macvlan vrf, macvlan up,"
        " device, device up, port, vlan"
    ),
    "device first": (
        "device, device up, bridge, port, vlan, bridge up, svi, svi vrf, macvlan,"
        " macvlan vrf, macvlan up, svi up"
    ),
    "vlan last": (
        "bridge, device, port, svi, svi vrf, macvlan, macvlan vrf, macvlan up,"
        " device up, bridge up, svi up, vlan"
    ),
    "vrf last": (
        "bridge, bridge up, svi, svi up, macvlan, macvlan up, device, port, vlan,"
        " device up, macvlan vrf, svi vrf"
    ),
    "everything up at the end": (
        "device, bridge, port, vlan, svi, svi vrf, macvlan, macvlan vrf, macvlan up,"
        " device up, bridge up, svi up"
    ),
}


@pytest.mark.parametrize("order", list(ORDERS))
def test_order(r1, order):
    "Each order of the steps ends in the same instance."
    expect(serves, r1, L3_VNI)
    gone(r1)
    steps = [step.strip() for step in ORDERS[order].split(",")]
    assert sorted(steps) == sorted(PIECES), "each step once"
    try:
        for step in steps:
            sh(r1, *PIECES[step])
        expect(serves, r1, L3_VNI)
        expect(
            stands,
            r1,
            L3_VNI,
            vlan=99,
            bridge="br9",
            tenantVrf="RED",
            routerMac=ANYCAST,
        )
        same_after_restart(r1, L3_VNI)
    finally:
        whole(r1)


# what goes, what brings it back, the reason zebra shows
PARTS = {
    "device down": (
        ["ip link set vxlan1000 down"],
        ["ip link set vxlan1000 up"],
        "vxlan-device-down",
    ),
    "device protodown": (
        ["ip link set vxlan1000 protodown on"],
        ["ip link set vxlan1000 protodown off"],
        "vxlan-device-down",
    ),
    "no bridge": (
        ["ip link set vxlan1000 nomaster"],
        [
            "ip link set vxlan1000 master br9",
            "bridge vlan add vid 99 dev vxlan1000 pvid untagged",
        ],
        "no-bridge",
    ),
    "no vlan": (
        ["bridge vlan del vid 99 dev vxlan1000"],
        ["bridge vlan add vid 99 dev vxlan1000 pvid untagged"],
        "no-vlan",
    ),
    "svi down": (
        ["ip link set vlan99 down"],
        ["ip link set vlan99 up"],
        "svi-down",
    ),
    "svi in the default vrf": (
        ["ip link set vlan99 nomaster"],
        ["ip link set vlan99 master RED"],
        "vrf-mismatch",
    ),
}


@pytest.mark.parametrize("part", list(PARTS))
def test_part_lost_and_back(r1, part):
    """An instance that misses a part is withdrawn. With the part back it is as
    before."""
    lost, back, _ = PARTS[part]
    expect(serves, r1, L3_VNI)
    sh(r1, *lost)
    try:
        expect(stands, r1, L3_VNI, state="Down")
        expect(withdrawn, r1, L3_VNI, count=20)
        same_after_restart(r1, L3_VNI)
    finally:
        sh(r1, *back)
    expect(serves, r1, L3_VNI, count=30)
    same_after_restart(r1, L3_VNI)


@pytest.mark.parametrize("part", list(PARTS))
def test_reason(r1, part):
    "zebra shows which part an instance misses."
    lost, back, reason = PARTS[part]
    expect(serves, r1, L3_VNI)
    sh(r1, *lost)
    try:
        expect(stands, r1, L3_VNI, state="Down", downReason=reason, count=20)
    finally:
        sh(r1, *back)
    expect(serves, r1, L3_VNI)


def test_svi_removed(r1):
    "The SVI is deleted and a new one comes late."
    expect(serves, r1, L3_VNI)
    sh(r1, "ip link del vlan99")
    try:
        expect(stands, r1, L3_VNI, svi=None, state="Down", downReason="no-svi")
        expect(withdrawn, r1, L3_VNI)
    finally:
        svi(r1, "br9", 99)
    expect(serves, r1, L3_VNI)
    same_after_restart(r1, L3_VNI)


@pytest.fixture(name="link_detect")
def fixture_link_detect(r1):
    "Sets the link detection of the L3VNI's device, on again afterwards."

    def change(on):
        config(
            r1,
            "configure terminal\ninterface vxlan1000\n%slink-detect\nexit\n"
            % ("" if on else "no "),
        )

    expect(serves, r1, L3_VNI)
    yield change
    change(True)
    expect(serves, r1, L3_VNI)


def test_link_detection(r1, link_detect):
    """The VXLAN device is held down and has no link: the instance on it is down
    with link detection. Without it the device counts as up, and so does the
    instance."""
    sh(r1, "ip link set vxlan1000 protodown on")
    try:
        expect(stands, r1, L3_VNI, state="Down", downReason="vxlan-device-down")
        expect(withdrawn, r1, L3_VNI)
        link_detect(False)
        expect(serves, r1, L3_VNI, count=20)
        link_detect(True)
        expect(stands, r1, L3_VNI, state="Down", downReason="vxlan-device-down")
        expect(withdrawn, r1, L3_VNI, count=20)
        same_after_restart(r1, L3_VNI)
    finally:
        sh(r1, "ip link set vxlan1000 protodown off")
    expect(serves, r1, L3_VNI)


def test_vlan_blocked_by_spanning_tree(r1):
    """Several spanning trees on the bridge: the kernel tells no change of a
    VLAN's state, zebra sees it with its next look at the port. In a new tree
    each port is disabled until somebody sets its state."""
    gone(r1)
    bridge(r1, "br9", extra="mst_enabled 1")
    port(r1, "h99", "br9", 99)
    svi(r1, "br9", 99)
    vxlan(r1, L3_VNI, "br9", 99)
    sh(r1, "bridge vlan global set dev br9 vid 99 msti 2")
    for dev in ("h99", "vxlan1000"):
        sh(r1, f"bridge mst set dev {dev} msti 2 state forwarding")
    try:
        expect(serves, r1, L3_VNI, count=45)
        sh(r1, "bridge mst set dev vxlan1000 msti 2 state blocking")
        expect(withdrawn, r1, L3_VNI, count=45)
        sh(r1, "bridge mst set dev vxlan1000 msti 2 state forwarding")
        expect(serves, r1, L3_VNI, count=45)
    finally:
        whole(r1)


def test_single_device_without_filtering(r2):
    """A bridge without VLAN filtering names no VNI to its single device: a frame
    goes into no tunnel, so an instance there is down."""
    expect(serves, r2, L3_VNI)
    sh(r2, "ip link set br0 type bridge vlan_filtering 0")
    try:
        expect(stands, r2, L3_VNI, state="Down", downReason="no-vlan", count=20)
        expect(withdrawn, r2, L3_VNI, count=20)
        same_after_restart(r2, L3_VNI)
    finally:
        sh(r2, "ip link set br0 type bridge vlan_filtering 1")
        bounce(r2, "vlan99", "vlan98", "vlan10", "vxlan0")
        for vni in VLANS:
            expect(serves, r2, vni)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
