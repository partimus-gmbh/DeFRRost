#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
An L3 instance of zebra follows its devices: VLAN filtering of the bridge
switched on and off, a link message that changes nothing, a new MAC of the
bridge, a VLAN that names another VNI, two MAC-VLANs on an SVI, two SVIs in a
VLAN and a VLAN that does not forward. After each change zebra shows the instance as
a zebra started now does, and bgpd is told the same, once and without an end
if the instance serves before and behind the change.

Every test starts with all instances up and leaves them so.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from stand import (
    L3_VNI,
    VLANS,
    alias_seen,
    announced,
    announced_since,
    bgpd_at_zebra,
    bounce,
    expect,
    mac_of,
    router_mac_at,
    same_after_restart,
    seen_down,
    serves,
    sh,
    stands,
    started,
    told,
    vxlan,
    withdrawn,
    zebra_restart,
)

LOW_MAC = "00:00:5e:00:53:01"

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


@pytest.fixture(name="filtering")
def fixture_filtering(r1):
    """Switches the VLAN filtering of the L3VNI's bridge. It is on again
    afterwards, the device bound anew."""

    def switch(on):
        sh(r1, "ip link set br9 type bridge vlan_filtering %d" % on)

    expect(serves, r1, L3_VNI)
    yield switch
    switch(1)
    bounce(r1, "vxlan1000")
    expect(serves, r1, L3_VNI)


def on_the_bridge(router, filtering):
    "The bridge is the SVI of the L3VNI, for a zebra that never saw another one."
    filtering(0)
    zebra_restart(router)
    expect(serves, router, L3_VNI, "br9")


def test_filtering_off_svi(r1, filtering):
    """Without VLAN filtering the bridge itself is the SVI. It has the MAC that the VLAN
    device has, so there is nothing to tell bgpd."""
    before = announced(r1)
    assert mac_of(r1, "br9") == mac_of(r1, "vlan%d" % VLANS[L3_VNI])
    filtering(0)
    expect(serves, r1, L3_VNI, "br9", count=20)
    assert announced_since(r1, before, 0, 0) is None
    same_after_restart(r1, L3_VNI)


def test_filtering_on_svi(r1, filtering):
    """With VLAN filtering the VLAN device is the SVI, the bridge was it before. bgpd is
    told nothing of it, the MAC is the same."""
    on_the_bridge(r1, filtering)
    before = announced(r1)
    filtering(1)
    expect(serves, r1, L3_VNI, count=20)
    assert announced_since(r1, before, 0, 0) is None
    same_after_restart(r1, L3_VNI)


def test_filtering_on_told(r1, filtering):
    "An instance shown as down is not announced, one shown as up is."
    on_the_bridge(r1, filtering)
    filtering(1)

    def agree():
        up = stands(r1, L3_VNI, state="Up") is None
        at_bgp = told(r1, L3_VNI)
        return None if up == at_bgp else "zebra has it up: %s, bgpd: %s" % (up, at_bgp)

    # the message behind the switch: zebra has handled both
    sh(r1, "ip link set br9 alias switched")
    expect(alias_seen, r1, "br9", "switched")
    expect(agree, count=20)


def test_new_mac_of_bridge(r1, r2, filtering):
    """The bridge that is the SVI has another MAC: bgpd is told once, and the
    other VTEP loses no route meanwhile."""
    on_the_bridge(r1, filtering)
    expect(router_mac_at, r2, r1, "br9")
    before = announced(r1)
    deleted = bgpd_at_zebra(r2)["ipv4Routes"]["delete"]
    old = mac_of(r1, "br9")
    sh(r1, "ip link set br9 address %s" % LOW_MAC)
    try:
        expect(stands, r1, L3_VNI, routerMac=LOW_MAC)
        expect(router_mac_at, r2, r1, "br9", count=20)
        assert announced_since(r1, before, 1, 0) is None
        assert bgpd_at_zebra(r2)["ipv4Routes"]["delete"] == deleted
    finally:
        sh(r1, "ip link set br9 address %s" % old)
        expect(router_mac_at, r2, r1, "br9")


@pytest.mark.parametrize(
    "name,dev",
    [
        ("r1", "vxlan1000"),
        ("r1", "vlan99"),
        ("r1", "br9"),
        ("r2", "vxlan0"),
        ("r2", "vlan99"),
    ],
)
def test_message_without_change(tgen, name, dev):
    "A link message that changes nothing of an instance announces nothing."
    router = tgen.gears[name]
    for vni in VLANS:
        expect(serves, router, vni)
    before = announced(router)
    for i in range(5):
        sh(router, "ip link set %s alias text%d" % (dev, i))
    expect(alias_seen, router, dev, "text4")
    assert announced_since(router, before, 0, 0) is None


def test_vlan_names_another_vni(r1):
    """The SVI goes down and up on a VLAN that names a VNI nobody declares,
    which came first there."""
    expect(serves, r1, L3_VNI)
    sh(r1, "ip link del vxlan1000")
    expect(withdrawn, r1, L3_VNI)
    vxlan(r1, 900, "br9", 99)
    vxlan(r1, L3_VNI, "br9", 99)
    try:
        expect(serves, r1, L3_VNI)
        sh(r1, "ip link set vlan99 down")
        expect(stands, r1, L3_VNI, state="Down")
        expect(withdrawn, r1, L3_VNI, count=20)
        sh(r1, "ip link set vlan99 up")
        expect(serves, r1, L3_VNI, count=20)
    finally:
        sh(r1, "ip link del vxlan900", "ip link del vxlan1000")
        expect(withdrawn, r1, L3_VNI)
        vxlan(r1, L3_VNI, "br9", 99)
        sh(r1, "ip link set vlan99 up")
    expect(serves, r1, L3_VNI)


@pytest.mark.parametrize("order", [("mv1", "mv2"), ("mv2", "mv1")])
def test_two_macvlans(r1, order):
    """Two MAC-VLANs of an SVI are up: the one with the lowest index gives the
    anycast MAC, whichever came up first."""
    expect(serves, r1, L3_VNI)
    for i in (1, 2):
        sh(
            r1,
            "ip link add mv%d link vlan99 address 00:00:5e:00:01:0%d type macvlan"
            " mode private" % (i, i),
            "ip link set mv%d addrgenmode none" % i,
            "ip link set mv%d master RED" % i,
        )
    try:
        for i, dev in enumerate(order):
            sh(r1, "ip link set %s up" % dev)
            if i == 0:
                expect(
                    stands,
                    r1,
                    L3_VNI,
                    routerMac="00:00:5e:00:01:0%s" % dev[2],
                    count=30,
                )
            sh(r1, "ip link set %s alias seen" % dev)
            expect(alias_seen, r1, dev, "seen")
        expect(stands, r1, L3_VNI, routerMac="00:00:5e:00:01:01", count=20)
        same_after_restart(r1, L3_VNI)
    finally:
        sh(r1, "ip link del mv1", "ip link del mv2")


def test_second_svi_goes(r1):
    """Two SVIs of the VLAN are up, one for each VLAN protocol. The instance has
    the one with the lowest index: the other one goes down and nothing is told."""
    expect(serves, r1, L3_VNI)
    before = announced(r1)
    sh(
        r1,
        "ip link add link br9 name second type vlan protocol 802.1ad id 99",
        "ip link set second addrgenmode none",
        "ip link set second master RED",
        "ip link set second up",
        "ip link set second alias up",
    )
    try:
        expect(alias_seen, r1, "second", "up")
        sh(r1, "ip link set second down")
        expect(seen_down, r1, "second")
        assert announced_since(r1, before, 0, 0) is None
        assert serves(r1, L3_VNI) is None
    finally:
        sh(r1, "ip link del second")
        bounce(r1, "vlan99")
    expect(serves, r1, L3_VNI)


@pytest.fixture(name="vlan_state")
def fixture_vlan_state(r1, r2):
    """Sets the state of the L3VNI's VLAN on the port of its device, forwarding
    again afterwards."""
    devs = {"r1": "vxlan1000", "r2": "vxlan0"}

    def change(router, state):
        dev = devs[router.name]
        sh(router, "bridge vlan set dev %s vid 99 state %s" % (dev, state))

    for router in (r1, r2):
        expect(serves, router, L3_VNI)
    yield change
    for router in (r1, r2):
        change(router, "forwarding")
        expect(serves, router, L3_VNI)


@pytest.mark.parametrize("state", ["disabled", "listening", "learning", "blocking"])
@pytest.mark.parametrize("name", ["r1", "r2"])
def test_vlan_state(tgen, vlan_state, name, state):
    """A VLAN that does not forward withdraws its instance on either kind of
    device, a zebra started then does not announce it."""
    router = tgen.gears[name]
    vlan_state(router, state)
    expect(withdrawn, router, L3_VNI, count=20)
    expect(stands, router, L3_VNI, state="Down", downReason="vlan-blocked")
    same_after_restart(router, L3_VNI)
    vlan_state(router, "forwarding")
    expect(serves, router, L3_VNI, count=20)


def test_vlan_blocked_then_learning(r2, vlan_state):
    "A blocked VLAN that is learning passes no frame yet: the instance stays down."
    vlan_state(r2, "blocking")
    expect(withdrawn, r2, L3_VNI)
    vlan_state(r2, "learning")
    sh(r2, "ip link set vxlan0 alias learning")
    expect(alias_seen, r2, "vxlan0", "learning")
    same_after_restart(r2, L3_VNI)
    assert withdrawn(r2, L3_VNI) is None
    vlan_state(r2, "forwarding")
    expect(serves, r2, L3_VNI, count=20)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
