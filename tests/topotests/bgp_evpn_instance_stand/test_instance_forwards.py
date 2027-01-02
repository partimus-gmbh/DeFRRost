#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Where the kernel has the router MAC and the next hop of the other VTEP while an
L3 instance moves: VLAN filtering of the bridge switched off and on, another
SVI in the same VLAN, two VNIs of a single device that exchange their VLANs,
a new MAC of the SVI or of the VXLAN device, another VXLAN device or another
VLAN while bgpd is away. They are at the present place of the instance and at
no older one, and a frame of the tenant reaches the other VTEP.

Every test starts with all instances up and leaves them so.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from stand import (
    L3_VNI,
    LO,
    OTHER_L3_VNI,
    TENANTS,
    VLANS,
    announced,
    announced_since,
    asked,
    bounce,
    end,
    exchanged,
    expect,
    mac_of,
    pings,
    router_mac_at,
    same_after_restart,
    serves,
    sh,
    stands,
    start,
    started,
    svi,
    vxlan,
    withdrawn,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    tgen = started(request, hosts=True)
    yield tgen
    tgen.stop_topology()


@pytest.fixture(name="r1")
def fixture_r1(tgen):
    return tgen.gears["r1"]


@pytest.fixture(name="r2")
def fixture_r2(tgen):
    return tgen.gears["r2"]


NEW_MAC = "00:00:5e:00:53:77"


def placed(router, mac, dev, vlans, next_hops, vrf="RED"):
    """The kernel's rows of the router MAC behind the VXLAN device dev are in
    vlans (None: no VLAN), and of the devices in vrf those in next_hops have
    the next hop with this MAC."""
    vtep = LO["r2" if router.name == "r1" else "r1"]
    rows = json.loads(router.cmd_raises("bridge -j fdb show dev %s" % dev))
    got_rows = {r.get("vlan") for r in rows if r["mac"] == mac and r.get("master")}
    neighbors = json.loads(
        router.cmd_raises("ip -j neigh show nud all vrf %s" % vrf) or "[]"
    )
    got_hops = {
        n["dev"] for n in neighbors if n["dst"] == vtep and n.get("lladdr") == mac
    }
    if (got_rows, got_hops) == (set(vlans), set(next_hops)):
        return None
    return "%s has %s in the VLANs %s of %s and as next hop on %s, not %s and %s" % (
        router.name,
        mac,
        got_rows,
        dev,
        got_hops,
        set(vlans),
        set(next_hops),
    )


def both_ping(r1, r2, vrf):
    expect(pings, r1, r2, vrf, count=20)
    expect(pings, r2, r1, vrf, count=20)


@pytest.fixture(name="filtering")
def fixture_filtering(r1, r2):
    """Switches the VLAN filtering of br9 of r1. It is on again afterwards, the
    device bound anew."""

    def switch(on):
        sh(r1, "ip link set br9 type bridge vlan_filtering %d" % on)

    expect(serves, r1, L3_VNI)
    expect(placed, r1, mac_of(r2, "vlan99"), "vxlan1000", [99], ["vlan99"])
    both_ping(r1, r2, "RED")
    yield switch
    switch(1)
    # what a failed test left at the other place, for the next one
    mac = mac_of(r2, "vlan99")
    r1.run("bridge fdb del %s dev vxlan1000 master" % mac)
    r1.run("ip neigh flush dev br9 nud all")
    bounce(r1, "vlan99", "vxlan1000")
    expect(serves, r1, L3_VNI)


def test_filtering_off(r1, r2, filtering):
    """The next hop goes from the VLAN device to the bridge, the router MAC gets
    a row without a VLAN. The kernel copies such a row to the VLANs of the port."""
    filtering(0)
    expect(placed, r1, mac_of(r2, "vlan99"), "vxlan1000", [None, 99], ["br9"])
    both_ping(r1, r2, "RED")


def test_filtering_on(r1, r2, filtering):
    """And back: the row of the VLAN and the next hop on the VLAN device. The row
    without a VLAN stays, no frame finds it in a bridge that filters."""
    # a zebra that starts without filtering, and nothing of the time before
    end(r1, "zebra")
    filtering(0)
    r1.run("ip neigh flush dev vlan99 nud all")
    start(r1, "zebra")
    expect(asked, r1)
    expect(serves, r1, L3_VNI, "br9")
    expect(placed, r1, mac_of(r2, "vlan99"), "vxlan1000", [None, 99], ["br9"])
    filtering(1)
    expect(serves, r1, L3_VNI, count=20)
    expect(placed, r1, mac_of(r2, "vlan99"), "vxlan1000", [None, 99], ["vlan99"])
    both_ping(r1, r2, "RED")


@pytest.fixture(name="second_svi")
def fixture_second_svi(r1):
    """A second VLAN device for the VLAN 99 of br9, down. The kernel takes one
    for each VLAN protocol."""
    expect(serves, r1, L3_VNI)
    sh(
        r1,
        "ip link add link br9 name second type vlan protocol 802.1ad id 99",
        "ip link set second addrgenmode none",
        "ip link set second master RED",
    )
    yield "second"
    sh(r1, "ip link del second")
    bounce(r1, "vlan99")
    expect(serves, r1, L3_VNI)


def test_second_svi(r1, second_svi):
    "Of two SVIs that are up the instance has the one with the lowest index."
    sh(r1, "ip link set %s up" % second_svi)
    expect(stands, r1, L3_VNI, state="Up")
    same_after_restart(r1, L3_VNI)
    expect(serves, r1, L3_VNI, count=20)


def test_other_svi(r1, r2, second_svi):
    "The next hop is on the present SVI alone when another one takes over."
    mac = mac_of(r2, "vlan99")
    sh(r1, "ip link set vlan99 down")
    expect(withdrawn, r1, L3_VNI)
    sh(r1, "ip link set %s up" % second_svi)
    expect(serves, r1, L3_VNI, second_svi)
    expect(placed, r1, mac, "vxlan1000", [99], [second_svi])
    sh(r1, "ip link set vlan99 up")
    expect(serves, r1, L3_VNI)
    expect(placed, r1, mac, "vxlan1000", [99], ["vlan99"], count=20)
    both_ping(r1, r2, "RED")


def remap(router, old, new):
    "The rows (VLAN, VNI) of old become those of new in one batch."
    lines = ["vlan del vid %d dev vxlan0 tunnel_info id %d" % row for row in old]
    lines += ["vlan add vid %d dev vxlan0 tunnel_info id %d" % row for row in new]
    sh(router, "printf '%s\\n' | bridge -batch -" % "\\n".join(lines))


def on_other_vlans(r1, r2):
    "r2 has each L3VNI on the VLAN of the other one."
    for vni, vid in ((L3_VNI, 98), (OTHER_L3_VNI, 99)):
        expect(serves, r2, vni, "vlan%d" % vid)
        mac = mac_of(r1, "vlan%d" % VLANS[vni])
        vrf = TENANTS[vni]
        expect(placed, r2, mac, "vxlan0", [vid], ["vlan%d" % vid], vrf, count=20)
        both_ping(r1, r2, vrf)


@pytest.mark.parametrize("first", ["map", "svi"])
def test_exchange_l3(r1, r2, first):
    """Two L3VNIs of a single device exchange their VLANs in one batch. The SVI
    of each VLAN goes to the other tenant, behind the new map or before it:
    then both instances come up by the one message about the port."""
    straight, crossed = [(99, 1000), (98, 2000)], [(99, 2000), (98, 1000)]
    for vni in (L3_VNI, OTHER_L3_VNI):
        expect(serves, r2, vni)
        both_ping(r1, r2, TENANTS[vni])

    def move(old, new, vrfs):
        svis = ["ip link set vlan%d master %s" % vlan_vrf for vlan_vrf in vrfs]
        if first == "svi":
            sh(r2, *svis)
            for vni in (L3_VNI, OTHER_L3_VNI):
                expect(withdrawn, r2, vni)
        remap(r2, old, new)
        if first == "map":
            sh(r2, *svis)

    move(straight, crossed, [(99, "BLUE"), (98, "RED")])
    try:
        on_other_vlans(r1, r2)
        same_after_restart(r2, L3_VNI, OTHER_L3_VNI)
        on_other_vlans(r1, r2)
    finally:
        move(crossed, straight, [(99, "RED"), (98, "BLUE")])
        bounce(r2, "vxlan0")
        for vni in (L3_VNI, OTHER_L3_VNI):
            expect(serves, r2, vni)


def host_pings(tgen):
    out = tgen.gears["h1"].cmd("ping -c 1 -W 1 10.10.0.12")
    return None if " 0% packet loss" in out else "h1 does not reach h2: %s" % out


def test_exchange_l3_with_l2(tgen, r1, r2):
    """An L3VNI and an L2VNI of a single device exchange their VLANs in one
    batch, and the host's port goes to the new VLAN of the L2VNI."""
    straight, crossed = [(99, 1000), (10, 100)], [(99, 100), (10, 1000)]
    host_vlan = "bridge vlan %s vid %d dev r2-h2 pvid untagged"
    for vni in (L3_VNI, 100):
        expect(serves, r2, vni)
    both_ping(r1, r2, "RED")
    expect(host_pings, tgen)
    remap(r2, straight, crossed)
    sh(r2, host_vlan % ("del", 10), host_vlan % ("add", 99))
    try:
        expect(serves, r2, L3_VNI, "vlan10")
        expect(serves, r2, 100, "vlan99")
        mac = mac_of(r1, "vlan99")
        expect(placed, r2, mac, "vxlan0", [10], ["vlan10"], count=20)
        both_ping(r1, r2, "RED")
        expect(host_pings, tgen)
        same_after_restart(r2, L3_VNI, 100)
        # the zebra started now has the route, and its rows are its own
        expect(router_mac_at, r2, r1, "br9")
        expect(placed, r2, mac, "vxlan0", [10], ["vlan10"], count=20)
    finally:
        remap(r2, crossed, straight)
        sh(r2, host_vlan % ("del", 99), host_vlan % ("add", 10))
        bounce(r2, "vxlan0")
        for vni in (L3_VNI, 100):
            expect(serves, r2, vni)
    try:
        expect(placed, r2, mac, "vxlan0", [99], ["vlan99"], count=20)
    finally:
        # what a failed test left at the other place, for the next one
        r2.run("bridge fdb del %s dev vxlan0 vlan 10 master" % mac)
        r2.run("ip neigh del %s dev vlan10" % LO["r1"])


def test_new_mac_of_svi(r1, r2):
    """The SVI of r1 gets another MAC: bgpd is told once, without an end of the
    instance, r2 has the new router MAC, and r1 has its next hop on the SVI
    again, which the kernel took away."""
    expect(serves, r1, L3_VNI)
    both_ping(r1, r2, "RED")
    old = mac_of(r1, "vlan99")
    before = announced(r1)
    sh(r1, "ip link set vlan99 address %s" % NEW_MAC)
    try:
        expect(placed, r2, NEW_MAC, "vxlan0", [99], ["vlan99"])
        expect(placed, r2, old, "vxlan0", [], [])
        expect(placed, r1, mac_of(r2, "vlan99"), "vxlan1000", [99], ["vlan99"])
        both_ping(r1, r2, "RED")
        assert announced_since(r1, before, 1, 0) is None
    finally:
        sh(r1, "ip link set vlan99 address %s" % old)
        expect(placed, r2, old, "vxlan0", [99], ["vlan99"])


def on_device(router, macs):
    "The next hop on the single device has one of the MACs of the other VTEP."
    entries = json.loads(
        router.cmd_raises("ip -j neigh show nud all dev vxlan0") or "[]"
    )
    got = [e.get("lladdr") for e in entries if e["dst"] == LO["r1"]]
    return None if len(got) == 1 and got[0] in macs else "vxlan0 has %s" % got


def test_new_mac_of_device(r1, r2):
    """The single device gets another MAC and the kernel drops its neighbors:
    the next hops of the L3VNIs are there again."""
    for vni in (L3_VNI, OTHER_L3_VNI):
        expect(serves, r2, vni)
    macs = [mac_of(r1, svi) for svi in ("vlan98", "vlan99")]
    # a bridge without a MAC of its own would take the device's
    sh(r2, "ip link set br0 address %s" % mac_of(r2, "br0"))
    expect(on_device, r2, macs)
    old = mac_of(r2, "vxlan0")
    sh(r2, "ip link set vxlan0 address %s" % NEW_MAC)
    try:
        expect(on_device, r2, macs, count=20)
        expect(placed, r2, macs[1], "vxlan0", [99], ["vlan99"], count=20)
        both_ping(r1, r2, "RED")
    finally:
        sh(r2, "ip link set vxlan0 address %s" % old)
        bounce(r2, "vxlan0")
        for vni in (L3_VNI, OTHER_L3_VNI):
            expect(serves, r2, vni)


@pytest.fixture(name="bgpd_away")
def fixture_bgpd_away(r1, r2):
    """Ends the bgpd of a router without a word, its routes stay. It is there
    again afterwards."""
    ended = []

    def away(router):
        both_ping(r1, r2, "RED")
        end(router, "bgpd")
        ended.append(router)
        both_ping(r1, r2, "RED")

    yield away
    for router in ended:
        start(router, "bgpd")
        for vni in (L3_VNI, OTHER_L3_VNI, 100):
            expect(serves, router, vni)
    # the one that began anew first: then the session of the other is the new one
    for router in ended + [r1, r2]:
        expect(exchanged, router)
    both_ping(r1, r2, "RED")


def test_other_device_without_bgpd(r1, r2, bgpd_away):
    """The VXLAN device is another one while bgpd is away: the router MAC of the
    route that stayed is behind the new device, and the tenant's frames pass."""
    expect(serves, r1, L3_VNI)
    mac = mac_of(r2, "vlan99")
    expect(placed, r1, mac, "vxlan1000", [99], ["vlan99"])
    bgpd_away(r1)
    sh(r1, "ip link del vxlan1000")
    vxlan(r1, L3_VNI, "br9", 99)
    expect(stands, r1, L3_VNI, state="Up", svi="vlan99")
    expect(placed, r1, mac, "vxlan1000", [99], ["vlan99"], count=20)
    both_ping(r1, r2, "RED")


def test_other_vlan_without_bgpd(r1, r2, bgpd_away):
    """The L3VNI of a single device goes to another VLAN while bgpd is away: the
    router MAC and the next hop of the route that stayed go there too."""
    expect(serves, r2, L3_VNI)
    mac = mac_of(r1, "vlan99")
    expect(placed, r2, mac, "vxlan0", [99], ["vlan99"])
    svi(r2, "br0", 97)
    sh(r2, "bridge vlan add vid 97 dev vxlan0")
    bgpd_away(r2)
    remap(r2, [(99, 1000)], [(97, 1000)])
    try:
        expect(stands, r2, L3_VNI, state="Up", svi="vlan97")
        expect(placed, r2, mac, "vxlan0", [97], ["vlan97"], count=20)
    finally:
        remap(r2, [(97, 1000)], [(99, 1000)])
        sh(r2, "ip link del vlan97", "bridge vlan del vid 97 dev br0 self")


def to_bridge(router, vni, br, vid):
    "The device of the VNI is a port of br, an access port of vid."
    sh(
        router,
        "ip link set vxlan%d nomaster" % vni,
        "ip link set vxlan%d master %s" % (vni, br),
        "bridge link set dev vxlan%d learning off" % vni,
        "bridge vlan add vid %d dev vxlan%d pvid untagged" % (vid, vni),
    )


def test_two_on_a_vlan_without_bgpd(r1, r2, bgpd_away):
    """The other L3VNI comes to the VLAN while bgpd is away. When none of the two
    has the VLAN any more, no router MAC and no next hop of the routes that stayed
    is in the kernel. The one that is left has its own again."""
    expect(serves, r1, L3_VNI)
    expect(serves, r1, OTHER_L3_VNI)
    mac, other = mac_of(r2, "vlan99"), mac_of(r2, "vlan98")
    expect(placed, r1, mac, "vxlan1000", [99], ["vlan99"])
    expect(placed, r1, other, "vxlan2000", [98], ["vlan98"], vrf="BLUE")
    bgpd_away(r1)
    to_bridge(r1, OTHER_L3_VNI, "br9", 99)
    try:
        for vni in (L3_VNI, OTHER_L3_VNI):
            expect(stands, r1, vni, state="Down", downReason="vlan-claimed-twice")
        expect(placed, r1, mac, "vxlan1000", [], [], count=20)
        expect(placed, r1, other, "vxlan2000", [], [], vrf="BLUE", count=20)
    finally:
        to_bridge(r1, OTHER_L3_VNI, "br8", 98)
    for vni, svi_name in ((L3_VNI, "vlan99"), (OTHER_L3_VNI, "vlan98")):
        expect(stands, r1, vni, state="Up", svi=svi_name)
    expect(placed, r1, mac, "vxlan1000", [99], ["vlan99"], count=20)
    expect(placed, r1, other, "vxlan2000", [98], ["vlan98"], vrf="BLUE", count=20)
    both_ping(r1, r2, "RED")


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
