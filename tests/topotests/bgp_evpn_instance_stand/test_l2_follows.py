#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
An L2 instance of zebra follows its devices: VLAN filtering of the bridge
switched on and off, a link message that changes nothing, a VLAN that names
another VNI, the state of a VLAN and two VNIs that exchange their VLANs. After
each change zebra shows the instance as a zebra started now does, and bgpd is
told the same.

Every test starts with all instances up and leaves them so.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import edit_ok
from stand import (
    L2_VNIS,
    alias_seen,
    announced,
    at_bgpd,
    at_zebra,
    bounce,
    bridge_row,
    expect,
    mac,
    map_vni,
    neighbor,
    same_after_restart,
    serves,
    sh,
    stands,
    started,
    svi,
    vxlan,
    withdrawn,
    zebra_restart,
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


def host(router, index, vid, vlan=True):
    "A static MAC behind the port of the VLAN vid, in this VLAN alone or in all."
    sh(
        router,
        "bridge fdb replace %s dev h%d master static%s"
        % (HOST % index, vid, " vlan %d" % vid if vlan else ""),
    )
    return HOST % index


@pytest.fixture(name="filtering")
def fixture_filtering(r1):
    """Switches the VLAN filtering of br3, the bridge of VNI 300. It is on again
    afterwards, the device bound anew."""

    def switch(on):
        sh(r1, "ip link set br3 type bridge vlan_filtering %d" % on)

    expect(serves, r1, 300)
    yield switch
    switch(1)
    bounce(r1, "vxlan300")
    expect(serves, r1, 300)


def test_filtering_off_svi(r1, filtering):
    "Without VLAN filtering the bridge itself is the SVI."
    filtering(0)
    expect(serves, r1, 300, "br3", count=20)
    same_after_restart(r1, 300)


def test_filtering_on_svi(r1, filtering):
    "With VLAN filtering the VLAN device is the SVI, the bridge was it before."
    filtering(0)
    zebra_restart(r1)
    expect(serves, r1, 300, "br3")
    filtering(1)
    expect(serves, r1, 300, count=20)
    same_after_restart(r1, 300)


def test_filtering_off_remote_mac(r1, r2, filtering):
    """A remote MAC gets its row without a VLAN when filtering goes. The kernel
    writes such a row into the VLANs of the port too."""
    address = host(r2, 0x41, 30)
    expect(mac, r1, 300, address, "remote")
    expect(bridge_row, r1, "vxlan300", address, [30])
    filtering(0)
    expect(bridge_row, r1, "vxlan300", address, [None], others=[30], count=20)


def test_filtering_off_local_mac(r1, r2, filtering):
    "A local MAC that is in the bridge without a VLAN too stays known."
    address = host(r1, 0x42, 30, vlan=False)
    expect(mac, r2, 300, address, "remote")
    filtering(0)
    sh(r1, "ip link set br3 alias unaware")
    expect(alias_seen, r1, "br3", "unaware")
    late = host(r1, 0x43, 30, vlan=False)
    expect(mac, r2, 300, late, "remote")
    expect(mac, r2, 300, address, "remote")


def test_filtering_off_neighbor(r1, filtering):
    """A neighbor of the VLAN device is none of the instance when the bridge
    is the SVI, one of the bridge is."""
    address = host(r1, 0x44, 30)
    neigh = "ip neigh replace %s lladdr %s dev %s nud reachable"
    sh(r1, neigh % ("10.30.0.44", address, "vlan30"))
    expect(neighbor, r1, 300, "10.30.0.44", "local")
    filtering(0)
    sh(r1, neigh % ("10.30.0.45", address, "br3"))
    expect(neighbor, r1, 300, "10.30.0.45", "local")
    expect(neighbor, r1, 300, "10.30.0.44", None, count=20)


GATEWAY = "00:00:5e:00:01:1e"


@pytest.fixture(name="gateway")
def fixture_gateway(r1, r2, filtering):
    "An anycast gateway of bd300 on r1's VLAN device, which has its MAC and address."
    irb = "/frr-services:services/vpls[name='bd300']/irb"
    old = r1.cmd_raises("cat /sys/class/net/vlan30/address").strip()
    sh(
        r1,
        "ip link set vlan30 address " + GATEWAY,
        "ip addr add 10.30.0.254/24 dev vlan30",
        "bridge fdb replace %s dev br3 vlan 30 self local" % GATEWAY,
    )
    irb_data = {
        "unsolicited-neighbor-learning": "enable",
        "anycast": [{"name": "gw", "mac": GATEWAY, "ipv4": ["10.30.0.254"]}],
    }
    edit_ok(r1, "merge", irb, {"frr-services:irb": irb_data})
    expect(mac, r2, 300, GATEWAY, "remote")
    yield
    edit_ok(r1, "delete", irb)
    sh(r1, "ip link set vlan30 address " + old)
    r1.run("ip addr del 10.30.0.254/24 dev vlan30")
    r1.run("bridge fdb del %s dev br3 vlan 30 self local" % GATEWAY)


def gateway_vlans(router):
    "The VLANs of the bridge's own rows of the gateway MAC."
    rows = json.loads(router.cmd_raises("bridge -j fdb show br br3 dev br3"))
    return {row.get("vlan") for row in rows if row["mac"] == GATEWAY}


def test_gateway_filtering_off(r1, r2, filtering, gateway):
    "The gateway's device is no SVI of the instance any more: it is withdrawn."
    filtering(0)
    expect(serves, r1, 300, "br3", count=20)
    expect(mac, r2, 300, GATEWAY, None, count=20)


def test_gateway_filtering_on(r1, r2, filtering, gateway):
    "The gateway's device is the SVI again: it is announced, in VLAN 30."
    filtering(0)
    zebra_restart(r1)
    expect(serves, r1, 300, "br3")
    expect(mac, r2, 300, GATEWAY, None)
    filtering(1)
    expect(mac, r2, 300, GATEWAY, "remote", count=20)
    expect(serves, r1, 300, count=20)
    assert 30 in gateway_vlans(r1)


@pytest.mark.parametrize(
    "name,dev",
    [
        ("r1", "vxlan100"),
        ("r1", "vlan10"),
        ("r1", "br0"),
        ("r2", "vxlan0"),
        ("r2", "vlan10"),
    ],
)
def test_message_without_change(tgen, name, dev):
    "A link message that changes nothing of an instance announces nothing."
    router = tgen.gears[name]
    for vni in L2_VNIS:
        expect(serves, router, vni)
    before = announced(router, "vni")
    for i in range(5):
        sh(router, "ip link set %s alias text%d" % (dev, i))
    expect(alias_seen, router, dev, "text4")
    assert announced(router, "vni") == before


def test_vlan_names_another_vni(r1):
    """The SVI goes down and up on a VLAN that names a VNI nobody declares,
    which was there first: the instance goes on without an SVI."""
    expect(serves, r1, 100)
    sh(r1, "ip link del vxlan100")
    expect(withdrawn, r1, 100)
    vxlan(r1, 900, "br0", 10)
    vxlan(r1, 100, "br0", 10)
    try:
        expect(serves, r1, 100)
        sh(r1, "ip link set vlan10 down")
        expect(stands, r1, 100, svi=None, tenantVrf="default", count=20)
        sh(r1, "ip link set vlan10 up")
        expect(serves, r1, 100, count=20)
    finally:
        sh(r1, "ip link del vxlan900", "ip link del vxlan100")
        expect(withdrawn, r1, 100)
        vxlan(r1, 100, "br0", 10)
        sh(r1, "ip link set vlan10 up")
        expect(serves, r1, 100)


@pytest.fixture(name="vlan_state")
def fixture_vlan_state(tgen):
    "Sets the state of VLAN 10 on the port of VNI 100, forwarding again afterwards."
    changed = set()

    def change(router, state):
        changed.add(router)
        dev = "vxlan0" if router.name == "r2" else "vxlan100"
        sh(router, "bridge vlan set dev %s vid 10 state %s" % (dev, state))

    for name in ("r1", "r2"):
        expect(serves, tgen.gears[name], 100)
    yield change
    for router in list(changed):
        change(router, "forwarding")
        expect(serves, router, 100)


@pytest.mark.parametrize("state", ["disabled", "listening", "learning", "blocking"])
@pytest.mark.parametrize("name", ["r1", "r2"])
def test_vlan_state(tgen, vlan_state, name, state):
    "In every state but forwarding the instance is down, on either kind of device."
    router = tgen.gears[name]
    vlan_state(router, state)
    expect(withdrawn, router, 100, count=20)
    same_after_restart(router, 100)
    vlan_state(router, "forwarding")
    expect(serves, router, 100, count=20)


def test_vlan_blocked_then_learning(r2, vlan_state):
    "A VLAN that goes from blocking to learning is still down, after a restart too."
    vlan_state(r2, "blocking")
    expect(withdrawn, r2, 100)
    vlan_state(r2, "learning")
    zebra_restart(r2)
    # zebra tells the VNIs in their order: with the others it is done with this one
    for vni in (200, 300):
        expect(serves, r2, vni)
    assert withdrawn(r2, 100) is None


def test_exchange(r1, r2):
    """Two VNIs of a single device exchange their VLANs in one batch. The same
    host MAC is behind both VLANs, and another one in both VNIs behind r1."""
    for vid in (10, 20):
        here = host(r2, 0x51, vid)
        there = host(r1, 0x52, vid)
    for vni in (100, 200):
        expect(mac, r1, vni, here, "remote")
        expect(mac, r2, vni, there, "remote")
    expect(bridge_row, r2, "vxlan0", there, [10, 20])

    def swap(old, new):
        lines = ["vlan del vid %d dev vxlan0 tunnel_info id %d" % row for row in old]
        lines += ["vlan add vid %d dev vxlan0 tunnel_info id %d" % row for row in new]
        sh(r2, "printf '%s\\n' | bridge -batch -" % "\\n".join(lines))

    straight, crossed = [(10, 100), (20, 200)], [(10, 200), (20, 100)]
    swap(straight, crossed)
    try:
        expect(serves, r2, 100, "vlan20")
        expect(serves, r2, 200, "vlan10")
        for vni in (100, 200):
            expect(mac, r2, vni, here, "local")
            expect(mac, r2, vni, there, "remote")
            expect(mac, r1, vni, here, "remote")
        expect(bridge_row, r2, "vxlan0", there, [10, 20])
        same_after_restart(r2, 100, 200)
    finally:
        swap(crossed, straight)
    expect(serves, r2, 100)
    expect(serves, r2, 200)


def group_of(router, vni, group):
    "zebra and bgpd have the multicast group of the VNI."
    got = [at(router, vni).get("mcastGroup") for at in (at_zebra, at_bgpd)]
    if got == [group, group]:
        return None
    return "%s: VNI %d has the groups %s, not %s" % (router.name, vni, got, group)


def test_groups_stay(r2):
    """The VNIs of a single device have a multicast group each. One of them goes to
    another VLAN and a VNI comes: every group is still there."""
    row = "bridge fdb %s 00:00:00:00:00:00 dev vxlan0 dst 239.1.1.%d src_vni %d via lo"
    groups = {vni: "239.1.1.%d" % (vni // 100) for vni in L2_VNIS}
    for vni in L2_VNIS:
        expect(serves, r2, vni)
        sh(r2, row % ("append", vni // 100, vni))
    try:
        for vni, group in groups.items():
            expect(group_of, r2, vni, group)
        svi(r2, "br0", 11)
        sh(
            r2,
            "bridge vlan del vid 10 dev vxlan0 tunnel_info id 100",
            "bridge vlan add vid 11 dev vxlan0",
            "bridge vlan add vid 11 dev vxlan0 tunnel_info id 100",
        )
        expect(serves, r2, 100, "vlan11")
        for vni, group in groups.items():
            expect(group_of, r2, vni, group, count=20)
        sh(r2, "bridge vlan add vid 41 dev vxlan0")
        sh(r2, "bridge vlan add vid 41 dev vxlan0 tunnel_info id 410")
        sh(r2, "ip link set vxlan0 alias more")
        expect(alias_seen, r2, "vxlan0", "more")
        for vni, group in groups.items():
            expect(group_of, r2, vni, group, count=20)
        zebra_restart(r2)
        for vni, group in groups.items():
            expect(group_of, r2, vni, group)
    finally:
        r2.run("bridge vlan del vid 41 dev vxlan0")
        r2.run("bridge vlan del vid 11 dev vxlan0")
        r2.run("ip link del vlan11")
        map_vni(r2, 100, 10)
        for vni in L2_VNIS:
            r2.run(row % ("del", vni // 100, vni))
    for vni in L2_VNIS:
        expect(serves, r2, vni)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
