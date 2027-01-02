#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
An L2 instance of zebra moves while hosts of an Ethernet segment's peer and
remote hosts are on it: to another VLAN, to a VXLAN device that was down, to an
SVI that was down or in no VRF. What bgpd told of them is at the present
place of the instance afterwards, and the hosts reach each other.

hm is on both VTEPs by one segment. It sends on one link alone, so the other
VTEP knows it by its segment peer's route only. h1 and h2 are behind one VTEP
each. Every test starts with all instances up and leaves them so.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from stand import (
    ESI,
    HM_IP,
    HM_MAC,
    LO,
    SEGMENT,
    alias_seen,
    announced,
    bounce,
    bridge_row,
    expect,
    hm_sends_to,
    mac,
    neighbor,
    serves,
    sh,
    show,
    stands,
    started,
    svi,
    withdrawn,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    tgen = started(request, hosts=True, segment=True)
    yield tgen
    tgen.stop_topology()


def move(router, old, new, keep=False):
    """VNI 100 of router and the ports of its hosts go from the VLAN old to new in
    one batch. keep: the ports of the hosts stay in the old one as well."""
    hosts = [SEGMENT, "%s-h%s" % (router.name, router.name[1:])]
    lines = ["vlan add vid %d dev %s pvid untagged" % (new, dev) for dev in hosts]
    if router.name == "r1":
        lines += [
            "vlan add vid %d dev vxlan100 pvid untagged" % new,
            "vlan del vid %d dev vxlan100" % old,
        ]
    else:
        lines += [
            "vlan del vid %d dev vxlan0 tunnel_info id 100" % old,
            "vlan add vid %d dev vxlan0" % new,
            "vlan add vid %d dev vxlan0 tunnel_info id 100" % new,
        ]
    if not keep:
        lines += ["vlan del vid %d dev %s" % (old, dev) for dev in hosts]
    sh(router, "printf '%s\\n' | bridge -batch -" % "\\n".join(lines))


def static_row(router, vid):
    "None if the bridge has no row of hm behind the segment in vid that stays for good."
    rows = json.loads(router.cmd_raises("bridge -j fdb show dev " + SEGMENT))
    for row in rows:
        if row["mac"] == HM_MAC and row.get("vlan") == vid and row["state"]:
            return "%s: hm's row in VLAN %d is %s" % (router.name, vid, row)
    return None


def peer_host(router, vid):
    """router has hm as a host the segment's peer told of, the MAC and the
    neighbor, in zebra and in the kernel, both in the VLAN vid. An older row in the
    other VLAN is no matter here."""
    entry = show(router, "show evpn mac vni 100 mac %s json" % HM_MAC) or {}
    entry = entry.get(HM_MAC, entry)
    if entry.get("type") != "local" or not (
        entry.get("peerActive") or entry.get("peerProxy")
    ):
        return "%s: hm's MAC is %s" % (router.name, entry)
    wrong = neighbor(router, 100, HM_IP, "local")
    if wrong:
        return wrong
    wrong = bridge_row(router, SEGMENT, HM_MAC, [vid], others={10, 11} - {vid})
    if wrong:
        return wrong
    rows = json.loads(router.cmd_raises("ip -j neigh show dev vlan%d" % vid) or "[]")
    if [r for r in rows if r["dst"] == HM_IP and r.get("lladdr") == HM_MAC]:
        return None
    return "%s: no neighbor %s on vlan%d: %s" % (router.name, HM_IP, vid, rows)


def peer_has_neighbor(router):
    "The segment's peer has told router of hm's neighbor as one it has itself."
    entry = show(router, "show evpn arp-cache vni 100 ip %s json" % HM_IP) or {}
    if entry.get("peerActive") and not entry.get("peerProxy"):
        return None
    return "%s: the neighbor %s is %s" % (router.name, HM_IP, entry)


def host_mac(tgen, name):
    return tgen.gears[name].cmd_raises("cat /sys/class/net/eth0/address").strip()


def remote_host(router, address, ip, vid):
    "The kernel of router has the other VTEP's host in the VLAN vid."
    dev = "vxlan0" if router.name == "r2" else "vxlan100"
    wrong = bridge_row(router, dev, address, [vid])
    if wrong:
        return wrong
    rows = json.loads(router.cmd_raises("ip -j neigh show dev vlan%d" % vid) or "[]")
    if [r for r in rows if r["dst"] == ip and r.get("lladdr") == address]:
        return None
    return "%s: no neighbor %s on vlan%d: %s" % (router.name, ip, vid, rows)


def reaches(host, ip):
    out = host.cmd("ping -c 1 -W 1 " + ip)
    return None if " 0% packet loss" in out else "%s: %s" % (host.name, out)


class Scene:
    "What a case needs of the VTEP that changes, mover, and of the other one, peer."

    def __init__(self, tgen, name):
        self.tgen = tgen
        self.mover = tgen.gears[name]
        self.peer = tgen.gears["r2" if name == "r1" else "r1"]
        self.dev = "vxlan100" if name == "r1" else "vxlan0"
        self.host = tgen.gears["h" + name[1:]]
        far = "h" + self.peer.name[1:]
        self.far_ip = "10.10.0.1" + self.peer.name[1:]
        self.far_mac = host_mac(tgen, far)
        self.far = tgen.gears[far]

    def hosts(self, vid):
        "All hosts are where the instance is, in the VLAN vid of the mover."
        expect(peer_host, self.mover, vid, count=20)
        expect(remote_host, self.mover, self.far_mac, self.far_ip, vid, count=20)

    def traffic(self):
        for ip in (self.far_ip, HM_IP):
            expect(reaches, self.host, ip, count=20)


@pytest.fixture(name="scene", params=["r1", "r2"])
def fixture_scene(tgen, request):
    "Every host is known: hm to the mover by its peer alone."
    scene = Scene(tgen, request.param)
    for router in (scene.mover, scene.peer):
        expect(serves, router, 100)
    hm_sends_to(tgen, scene.peer)
    expect(reaches, tgen.gears["hm"], "10.10.0." + scene.peer.name[1:])
    # a neighbor that the peer has of the mover alone would go with the mover's route
    sh(
        scene.peer,
        "ip neigh replace %s lladdr %s dev vlan10 nud reachable" % (HM_IP, HM_MAC),
    )
    expect(peer_has_neighbor, scene.mover)
    expect(reaches, scene.far, "10.10.0." + scene.peer.name[1:])
    expect(reaches, scene.host, "10.10.0." + scene.mover.name[1:])
    scene.hosts(10)
    scene.traffic()
    yield scene
    sh(scene.mover, "ip link set %s up" % scene.dev)


@pytest.fixture(name="other_vlan")
def fixture_other_vlan(scene):
    "The VLAN 11 with its SVI on the mover. VNI 100 is in VLAN 10 again afterwards."
    moved = []

    def change(keep=False):
        moved.append(True)
        move(scene.mover, 10, 11, keep)

    svi(scene.mover, "br0", 11)
    yield change
    if moved:
        move(scene.mover, 11, 10)
        scene.mover.run("bridge fdb del %s dev %s master vlan 11" % (HM_MAC, SEGMENT))
    sh(scene.mover, "ip link del vlan11")
    bounce(scene.mover, scene.dev)
    expect(serves, scene.mover, 100)


def test_other_vlan(scene, other_vlan):
    "The instance goes to another VLAN, and its hosts go with it."
    other_vlan()
    expect(serves, scene.mover, 100, "vlan11")
    scene.hosts(11)
    scene.traffic()


def test_other_vlan_while_down(scene, other_vlan):
    """The same with the VXLAN device down in between: bgpd is told of the end of
    the instance and of a new one, and sends its peer's hosts and the remote ones."""
    sh(scene.mover, "ip link set %s down" % scene.dev)
    expect(withdrawn, scene.mover, 100)
    other_vlan()
    sh(scene.mover, "ip link set %s up" % scene.dev)
    expect(serves, scene.mover, 100, "vlan11")
    scene.hosts(11)
    scene.traffic()


@pytest.mark.parametrize("device", ["up", "down"])
@pytest.mark.parametrize("ports", ["stay", "leave"])
def test_no_row_in_the_old_vlan(scene, other_vlan, ports, device):
    """The peer's host has no row of zebra in the old VLAN that nobody would take
    away: with its port still in this VLAN, and with the port out of it, where the
    kernel takes a delete alone. The VXLAN device is up all the time or was down."""
    if device == "down":
        sh(scene.mover, "ip link set %s down" % scene.dev)
        expect(withdrawn, scene.mover, 100)
    other_vlan(keep=ports == "stay")
    sh(scene.mover, "ip link set %s up" % scene.dev)
    expect(serves, scene.mover, 100, "vlan11")
    scene.hosts(11)
    expect(static_row, scene.mover, 10, count=20)


def mac_routes(router, address):
    """What router's bgpd has of the MAC's own route, the one without an IP. When it
    heard of it last is left out: a route may be sent again."""
    out = show(router, "show bgp l2vpn evpn route detail type 2 json") or {}
    found = {}

    def timeless(node):
        if isinstance(node, list):
            return [timeless(item) for item in node]
        if isinstance(node, dict):
            return {
                key: timeless(value)
                for key, value in node.items()
                if key not in ("lastUpdate", "lastUpdateStr", "version")
            }
        return node

    def walk(node):
        for key, value in node.items():
            if key.endswith(address + "]"):
                found[key] = timeless(value)
            elif isinstance(value, dict):
                walk(value)

    walk(out)
    assert found, "%s: no route of %s: %s" % (router.name, address, out.keys())
    return found


def svi_changes(scene, gone, back):
    "The SVI of the mover is lost and comes back, all is as before afterwards."
    sh(scene.mover, gone)
    try:
        expect(stands, scene.mover, 100, tenantVrf="default")
    finally:
        sh(scene.mover, back)
    expect(serves, scene.mover, 100)
    scene.hosts(10)
    scene.traffic()


@pytest.mark.parametrize(
    "gone,back",
    [
        ("ip link set vlan10 down", "ip link set vlan10 up"),
        ("ip link set vlan10 nomaster", "ip link set vlan10 master RED"),
    ],
    ids=["down", "default vrf"],
)
def test_svi_alone(scene, gone, back):
    """The SVI alone changes: bgpd keeps the instance, and with the SVI of before
    the neighbors of the peer's and of the remote host are back."""
    deleted = announced(scene.mover, "vni")["delete"]
    svi_changes(scene, gone, back)
    assert announced(scene.mover, "vni")["delete"] == deleted


def test_svi_alone_mac_route(tgen, scene):
    "Nor does the route of a host's MAC: the peer has the same one afterwards."
    address = host_mac(tgen, scene.host.name)
    expect(mac, scene.peer, 100, address, "remote")
    before = mac_routes(scene.peer, address)
    svi_changes(scene, "ip link set vlan10 down", "ip link set vlan10 up")

    def same():
        after = mac_routes(scene.peer, address)
        return None if after == before else "before %s, after %s" % (before, after)

    expect(same, count=20)


def segment_vnis(router):
    "The VNIs the segment is attached to."
    out = show(router, "show evpn es-evi json")
    assert out is not None, "%s: no answer for the ES-EVIs" % router.name
    return {row["vni"] for row in out if row.get("esi")}


def attached(router, there):
    got = 100 in segment_vnis(router)
    return None if got == there else "%s: segment on VNI 100: %s" % (router.name, got)


def test_first_vlan_while_down(tgen):
    """A VXLAN device that is down gets its first VLAN: no segment is attached to
    its instance, and no host is learned for it, until it is up."""
    r1 = tgen.gears["r1"]
    address = "00:00:5e:00:53:71"
    expect(serves, r1, 100)
    expect(attached, r1, True)
    sh(r1, "ip link set vxlan100 down", "bridge vlan del vid 10 dev vxlan100")
    try:
        expect(withdrawn, r1, 100)
        expect(attached, r1, False)
        sh(r1, "bridge vlan add vid 10 dev vxlan100 pvid untagged")
        expect(stands, r1, 100, vlan=10)
        sh(r1, "bridge fdb replace %s dev h10 master static vlan 10" % address)
        # the message behind it: zebra has handled the row
        sh(r1, "ip link set h10 alias first")
        expect(alias_seen, r1, "h10", "first")
        assert attached(r1, False) is None
        assert mac(r1, 100, address, None) is None
        sh(r1, "ip link set vxlan100 up")
        expect(serves, r1, 100)
        expect(attached, r1, True)
        expect(mac, r1, 100, address, "local")
    finally:
        r1.run("bridge fdb del %s dev h10 master static vlan 10" % address)
        sh(r1, "bridge vlan add vid 10 dev vxlan100 pvid untagged")
        bounce(r1, "vxlan100")
        expect(serves, r1, 100)


def peer_has_segment(router, peer, there):
    "bgpd of router has the segment of peer on VNI 100, by the route of that VNI."
    out = show(router, "show bgp l2vpn evpn es-evi vni 100 json")
    if out is None:
        return "%s: no answer for the ES-EVIs of bgpd" % router.name
    got = any(
        "ead-per-evi" in vtep.get("flags", [])
        for entry in out
        if entry.get("esi") == ESI
        for vtep in entry.get("vteps", [])
        if vtep.get("vtep_ip") == LO[peer.name]
    )
    return (
        None if got == there else "%s: the segment on VNI 100: %s" % (router.name, out)
    )


def to_vlan(router, vni, old, new):
    "The device of the VNI is an access port of new, no more of old."
    sh(
        router,
        "bridge vlan add vid %d dev vxlan%d pvid untagged" % (new, vni),
        "bridge vlan del vid %d dev vxlan%d" % (old, vni),
    )


@pytest.mark.parametrize("filtering", [True, False], ids=["filtering", "plain"])
def test_two_on_the_vlan_of_a_segment(tgen, filtering):
    """Another L2 VNI is on the VLAN of the segment's port, or on the bridge that does
    not filter any more: neither has the segment while none serves. The one that is
    left has it again."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    expect(serves, r1, 100)
    expect(attached, r1, True)
    expect(peer_has_segment, r2, r1, True)
    try:
        if filtering:
            to_vlan(r1, 200, 20, 10)
        else:
            sh(r1, "ip link set br0 type bridge vlan_filtering 0")
        for vni in (100, 200):
            expect(stands, r1, vni, state="Down", downReason="vlan-claimed-twice")
        expect(attached, r1, False)
        assert 200 not in segment_vnis(r1)
        expect(peer_has_segment, r2, r1, False)
        if filtering:
            to_vlan(r1, 200, 10, 20)
        else:
            sh(r1, "ip link set vxlan200 nomaster")
        expect(stands, r1, 100, state="Up")
        expect(attached, r1, True)
        expect(peer_has_segment, r2, r1, True)
    finally:
        sh(
            r1,
            "ip link set vxlan200 master br0",
            "bridge link set dev vxlan200 learning off",
            "ip link set br0 type bridge vlan_filtering 1",
        )
        r1.run("bridge vlan del vid 10 dev vxlan200")
        sh(r1, "bridge vlan add vid 20 dev vxlan200 pvid untagged")
        for vni in (100, 200):
            expect(serves, r1, vni)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
