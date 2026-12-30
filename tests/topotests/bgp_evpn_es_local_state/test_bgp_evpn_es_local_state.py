#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What a leaf says about the hosts of an Ethernet segment while the segment
changes and the routes of the hosts do not.

leaf1, leaf2 and leaf3 are VTEPs with full mesh iBGP on the switch s1. They
have the VRF RED with the L3VNI 4001 (vxlan4001 in br4001) and in it the bridge
br100 (vxlan100, VNI 100). leaf1 and leaf2 have the Ethernet segment ESI on
their hostbond1. The host h1 has a port on each: it speaks through leaf2 only,
its port to leaf1 gives that leaf's bond its carrier. So leaf1 knows h1 from
leaf2's MAC/IP route alone. ce is a router of a customer: its BGP session with
leaf3 is in RED.

- leaf3 is remote from the segment and has h1's host route in RED through the
  segment's nexthop group. The group comes and goes with the A-D per EVI
  routes of leaf1 and leaf2: h1's route is the route it was, so its age stays
  and ce hears nothing of it.
- leaf1 has the segment. While it is local, h1 is a synchronized host at zebra
  and leaf1 has no host route of it. While it is not, or is in LACP bypass, h1
  is a host of leaf2.

Each test sets what it starts from itself. The last one leaves h1 silent, which
the leaves keep as an inactive host for a while.
"""

import json
import os
import sys
import time

import pytest
from lib import topotest
from lib.evpn_segment import add_segment_bridge, no_segment_ok, segment_ok
from lib.mgmt_edit import config, config_loads_ok, edit_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

SERVICES = "frr-services:services"
ROOT = "/" + SERVICES
MULTIHOMING = ROOT + "/domain[name='dc']/evpn/multihoming"
VRF = "/frr-vrf:vrf[name='%s']"
RED_BGP = VRF % "RED" + "/frr-bgp:bgp"
LEAVES = ("leaf1", "leaf2", "leaf3")
LO = {"leaf1": "10.0.0.1", "leaf2": "10.0.0.2", "leaf3": "10.0.0.3"}
GW = {"leaf1": "10.10.100.1", "leaf2": "10.10.100.2", "leaf3": "10.10.100.3"}
H1 = "10.10.100.11"
H1_MAC = "00:00:5e:00:53:11"
CE = "10.10.200.2"
# the segment of hostbond1 in the frr.conf
ESI = "03:44:38:39:ff:ff:02:00:00:01"
# two hosts of the segment that the ports learn and that say nothing
HOST_MAC = "00:00:5e:00:53:21"
MARKER_MAC = "00:00:5e:00:53:22"
MARKERS = ["10.10.%d.0/24" % n for n in range(220, 250)]


def build_topo(tgen):
    "The leaves on s1, h1 behind leaf2-eth1 and leaf1-eth1, ce behind leaf3-eth1."
    switch = tgen.add_switch("s1")
    for name in LEAVES:
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])
    tgen.add_router("ce")
    tgen.add_host("h1", "%s/24" % H1, "via %s" % GW["leaf2"])
    for name in ("leaf2", "leaf1"):
        tgen.add_link(tgen.gears["h1"], tgen.gears[name])
    tgen.add_link(tgen.gears["ce"], tgen.gears["leaf3"])


def add_vni(leaf, vni):
    "The VXLAN device vxlan<vni> in the bridge br<vni> of RED."
    for command in (
        "ip link add br%d type bridge" % vni,
        "ip link set br%d master RED" % vni,
        "ip link add vxlan%d type vxlan id %d dstport 4789 local %s nolearning"
        % (vni, vni, LO[leaf.name]),
        "ip link set vxlan%d master br%d addrgenmode none" % (vni, vni),
        "ip link set br%d up" % vni,
        "ip link set vxlan%d up" % vni,
    ):
        leaf.cmd_raises(command)


def add_segment_port(leaf):
    "hostbond1 with the port to h1, in br100."
    port = leaf.name + "-eth1"
    for command in (
        # h1's MAC stays in the bridge for the whole module: 3600 s
        "ip link set vb100 type bridge ageing_time 360000",
        "ip link add hostbond1 type bond mode active-backup",
        "ip link set %s down" % port,
        "ip link set %s master hostbond1" % port,
        "ip link set hostbond1 master vb100",
        "ip link set hostbond1 up",
        "ip link set %s up" % port,
    ):
        leaf.cmd_raises(command)


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    for name in LEAVES:
        leaf = tgen.gears[name]
        leaf.cmd_raises("ip link add RED type vrf table 10")
        leaf.cmd_raises("ip link set RED up")
        add_vni(leaf, 4001)
        add_segment_bridge(leaf, 100, LO[name], "RED")
        leaf.cmd_raises("ip addr add %s/24 dev br100" % GW[name])
        if name == "leaf3":
            leaf.cmd_raises("ip link set leaf3-eth1 master RED")
        else:
            add_segment_port(leaf)
    h1 = tgen.gears["h1"]
    for command in (
        "ip link set h1-eth1 down",
        "ip link set h1-eth1 addrgenmode none",
        # h1's address is at h1-eth0 alone
        "ip link set h1-eth1 arp off",
        "ip link set h1-eth1 up",
        "ip link set h1-eth0 address %s" % H1_MAC,
        # h1 says nothing a test does not ask it to
        "sysctl -w net.ipv6.conf.h1-eth0.disable_ipv6=1",
    ):
        h1.cmd_raises(command)
    for name in LEAVES + ("ce",):
        tgen.gears[name].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def expect(check, what, count=90):
    "check() returns None within count seconds."
    _, result = topotest.run_and_expect(check, None, count=count, wait=1)
    assert result is None, "%s: %s" % (what, result)


#
# what the routers say
#


def flat(paths):
    "A list of paths, nested lists flattened."
    got = []
    for path in paths or []:
        got += flat(path) if isinstance(path, list) else [path]
    return got


def red_path(leaf, prefix=H1 + "/32"):
    "bgpd's selected path of prefix in RED, None if none."
    out = leaf.vtysh_cmd("show bgp vrf RED ipv4 unicast %s json" % prefix, isjson=True)
    for path in flat(out.get("paths")):
        if path.get("bestpath", {}).get("overall"):
            return path
    return None


def zebra_host(leaf):
    "zebra's entry of h1's MAC and the one of its address in the VNI 100."
    out = leaf.vtysh_cmd("show evpn mac vni 100 mac %s json" % H1_MAC, isjson=True)
    mac = next((v for k, v in out.items() if k.lower() == H1_MAC), {})
    neigh = leaf.vtysh_cmd("show evpn arp-cache vni 100 ip %s json" % H1, isjson=True)
    return mac, neigh


def host_is(leaf, kind, synchronized):
    """A check: zebra has h1 as a host of the leaf (local) or of a peer
    (remote), and as one an active peer on the segment has, or not."""

    def check():
        for entry in zebra_host(leaf):
            if entry.get("type") != kind:
                return "h1 at zebra: %s" % json.dumps(entry)
            if bool(entry.get("peerActive")) != synchronized:
                return "h1's peer at zebra: %s" % json.dumps(entry)
        return None

    return check


def host_route(leaf, present):
    "A check: bgpd has h1's host route in RED, or not."

    def check():
        path = red_path(leaf)
        return None if bool(path) == present else "h1 in RED: %s" % json.dumps(path)

    return check


def zebra_route(leaf):
    "zebra's selected route of h1 in RED, None if none."
    out = leaf.vtysh_cmd("show ip route vrf RED %s/32 json" % H1, isjson=True)
    for entry in out.get(H1 + "/32", []):
        if entry.get("selected"):
            return entry
    return None


def group_is(leaf3, use, active):
    """A check: h1's host route at leaf3 asks for the segment's group (use),
    which is there (active), and zebra has the route by it. Where it asks for
    no group zebra has the route by its own next hop. The segment has active
    VTEPs or not (active) all the same, its group in RED is active in use
    only."""

    def check():
        out = leaf3.vtysh_cmd("show bgp l2vpn evpn es-vrf %s json" % ESI, isjson=True)
        entry = next((e for e in out if e.get("vrf") == "VRF RED"), {})
        if ("active" in entry.get("flags", [])) != (use and active):
            return "the segment in RED: %s" % json.dumps(entry)
        out = leaf3.vtysh_cmd("show bgp l2vpn evpn es %s json" % ESI, isjson=True)
        vteps = out.get("vteps", [])
        if any("active" in v.get("flags", []) for v in vteps) != active:
            return "the VTEPs of the segment: %s" % json.dumps(vteps)
        path = red_path(leaf3)
        if not path:
            return "no host route of h1 in RED"
        if (path.get("l3nhg"), path.get("l3nhgActive")) != (use, use and active):
            return "the host route of h1: %s" % json.dumps(path)
        route = zebra_route(leaf3)
        if use and not active:
            return "zebra has %s" % json.dumps(route) if route else None
        if not route or not route.get("installed"):
            return "zebra has %s" % json.dumps(route)
        if (route.get("nexthopGroupId") == entry.get("ipv4NHG")) != use:
            return "zebra's group of the host route: %s" % json.dumps(route)
        return None

    return check


def updates_from(router, neighbor):
    out = router.vtysh_cmd("show bgp neighbors %s json" % neighbor, isjson=True)
    return out[neighbor]["messageStats"]["updatesRecv"]


def updates_from_leaf3(ce):
    return updates_from(ce, "10.10.200.1")


def mac_is(leaf, mac, **want):
    "A check: zebra's entry of mac in the VNI 100 has the values of want."

    def check():
        entry = leaf.vtysh_cmd("show evpn mac vni 100 mac %s json" % mac, isjson=True)
        entry = next((v for k, v in entry.items() if k.lower() == mac), entry)
        if any(entry.get(name) != value for name, value in want.items()):
            return "%s at zebra: %s" % (mac, json.dumps(entry))
        return None

    return check


def ce_has(ce, prefix):
    def check():
        out = ce.vtysh_cmd("show bgp ipv4 unicast %s json" % prefix, isjson=True)
        return None if out.get("paths") else "ce has no route of %s" % prefix

    return check


#
# what the tests change
#


def multihoming(leaf, name, value):
    "The leaf name of the domain's multihoming container, None removes it."
    if value is None:
        edit_ok(leaf, "remove", MULTIHOMING + "/" + name)
        return
    leaves = {"evpn": {"multihoming": {name: value}}}
    edit_ok(leaf, "merge", ROOT, {SERVICES: {"domain": [dict(name="dc", **leaves)]}})


def a_d_per_evi(tgen, on):
    "leaf1 and leaf2 send their A-D per EVI routes, or not."
    for name in ("leaf1", "leaf2"):
        multihoming(tgen.gears[name], "ead-evi-send", None if on else "disable")


def segment(leaf, text):
    config(leaf, "configure terminal\ninterface hostbond1\n" + text)


def port_learns(leaf, mac):
    "The port of the segment at leaf learns mac."
    leaf.cmd_raises("bridge fdb replace %s dev hostbond1 master dynamic vlan 1" % mac)


def h1_speaks(tgen):
    "leaf2 hears h1 and leaf3 has its route from there."
    tgen.gears["h1"].cmd_raises("ip link set h1-eth0 arp on")

    def check():
        tgen.gears["h1"].run("ping -c 1 -W 1 %s" % GW["leaf2"])
        mac, neigh = zebra_host(tgen.gears["leaf2"])
        if mac.get("type") != "local" or neigh.get("type") != "local":
            return "h1 at leaf2's zebra: %s %s" % (mac, neigh)
        if mac.get("localInactive") or neigh.get("localInactive"):
            return "h1 is silent at leaf2: %s %s" % (mac, neigh)
        return host_route(tgen.gears["leaf3"], True)()

    expect(check, "h1 behind leaf2")


def h1_silent(tgen):
    "leaf2 forgets h1, which says nothing more."
    leaf2 = tgen.gears["leaf2"]
    tgen.gears["h1"].cmd_raises("ip link set h1-eth0 arp off")
    leaf2.cmd_raises("ip neigh del %s dev br100" % H1)
    leaf2.cmd_raises("bridge fdb del %s dev hostbond1 master" % H1_MAC)


def marker(tgen, prefix):
    "RED of leaf3 has a new network, which reaches ce behind all before it."
    leaf3, ce = tgen.gears["leaf3"], tgen.gears["ce"]
    networks = {"address-family": {"ipv4-unicast": {"network": [{"prefix": prefix}]}}}
    edit_ok(leaf3, "merge", RED_BGP, {"frr-bgp:bgp": networks})
    expect(ce_has(ce, prefix), "the marker %s at ce" % prefix)


#
# the tests
#


def test_the_configuration_loads(tgen):
    for name in LEAVES + ("ce",):
        config_loads_ok(tgen.gears[name])
    h1_speaks(tgen)
    expect(ce_has(tgen.gears["ce"], H1 + "/32"), "h1's host route at ce")


@pytest.mark.parametrize("suppress", (True, False), ids=("suppress", "no-suppress"))
@pytest.mark.parametrize("use", (None, "enable", "disable"))
def test_the_group_comes_and_goes(tgen, use, suppress):
    """The segment's group in RED of leaf3 goes and comes under h1's host
    route: the age of the route stays. With suppress-duplicate-updates ce gets
    no UPDATE but the one of the marker behind it, without it ce keeps the
    route. es-host-routes-use-nexthop-group unset, enable and disable."""
    leaf3, ce = tgen.gears["leaf3"], tgen.gears["ce"]
    used = use != "disable"
    multihoming(leaf3, "es-host-routes-use-nexthop-group", use)
    edit_ok(
        leaf3,
        "merge",
        RED_BGP,
        {"frr-bgp:bgp": {"suppress-duplicate-updates": suppress}},
    )
    a_d_per_evi(tgen, True)
    h1_speaks(tgen)
    expect(group_is(leaf3, used, True), "the group at the start")

    wrong = []
    for on in (False, True):
        change = "the group %s" % ("back" if on else "gone")
        marker(tgen, MARKERS.pop())
        learned = red_path(leaf3)["lastUpdate"]["epoch"]
        updates = updates_from_leaf3(ce)

        def old():
            age = time.time() - learned
            return None if age > 5 else "h1's host route is %d s old" % age

        expect(old, "the age before the change", count=10)
        a_d_per_evi(tgen, on)
        expect(group_is(leaf3, used, on), change)
        marker(tgen, MARKERS.pop())
        expect(ce_has(ce, H1 + "/32"), "h1's host route at ce")
        if not suppress:
            continue
        # one UPDATE is the marker's
        got = updates_from_leaf3(ce) - updates
        if got != 1:
            wrong.append("%s: %d UPDATEs at ce" % (change, got))
        now = red_path(leaf3)["lastUpdate"]["epoch"]
        if abs(now - learned) > 2:
            wrong.append("%s: h1's route %d s younger" % (change, now - learned))
    assert not wrong, "h1's host route changed: %s" % wrong


def segment_at_leaf1(tgen):
    "The segment is local to leaf1, not in bypass, and h1 is behind leaf2."
    leaf1 = tgen.gears["leaf1"]
    segment_ok(leaf1, "hostbond1", ESI)
    segment(leaf1, "no evpn mh bypass\n")
    a_d_per_evi(tgen, True)
    h1_speaks(tgen)
    expect(host_is(leaf1, "local", True), "h1 synchronized at leaf1")
    expect(host_route(leaf1, False), "no host route of h1 at leaf1")


@pytest.mark.parametrize("stored", (False, True), ids=("plain", "stored"))
def test_segment_ends_and_returns(tgen, stored):
    """leaf1's segment ends and returns: h1 is a host behind leaf2 with a host
    route in RED, then a synchronized one without. With leaf2's routes stored
    and replayed after each change (stored) as without."""
    leaf1 = tgen.gears["leaf1"]
    segment_at_leaf1(tgen)
    peer = {"address": "192.168.1.2"}
    peer["address-family"] = {"l2vpn-evpn": {"keep-pre-policy-routes": stored}}
    edit_ok(
        leaf1,
        "merge",
        VRF % "default" + "/frr-bgp:bgp",
        {"frr-bgp:bgp": {"neighbor": [peer]}},
    )

    def replay():
        if stored:
            leaf1.vtysh_cmd("clear bgp l2vpn evpn 192.168.1.2 soft in")

    replay()
    expect(host_is(leaf1, "local", True), "h1 synchronized at leaf1 at the start")
    no_segment_ok(leaf1, "hostbond1")
    replay()
    expect(host_route(leaf1, True), "h1's host route at leaf1 without the segment")
    expect(host_is(leaf1, "remote", False), "h1 at leaf1 without the segment")
    segment_ok(leaf1, "hostbond1", ESI)
    replay()
    expect(host_route(leaf1, False), "no host route of h1 with the segment back")
    expect(host_is(leaf1, "local", True), "h1 synchronized with the segment back")


def test_bypass_and_back(tgen):
    """leaf1's segment enters LACP bypass and leaves it: h1 is no synchronized
    host in it and one again after it. leaf2 then forgets h1: leaf1 has no
    active peer of it anymore."""
    leaf1 = tgen.gears["leaf1"]
    segment_at_leaf1(tgen)

    segment(leaf1, "evpn mh bypass\n")
    expect(host_route(leaf1, True), "h1's host route at leaf1 in bypass")

    def not_synchronized():
        for entry in zebra_host(leaf1):
            if entry.get("peerActive"):
                return "h1's peer at zebra: %s" % json.dumps(entry)
        return None

    expect(not_synchronized, "h1 at leaf1 in bypass")
    segment(leaf1, "no evpn mh bypass\n")
    expect(host_route(leaf1, False), "no host route of h1 at leaf1 after bypass")
    expect(host_is(leaf1, "local", True), "h1 synchronized at leaf1 after bypass")

    h1_silent(tgen)
    expect(not_synchronized, "h1 at leaf1 without leaf2's route")


def test_the_peer_s_word_is_not_passed_on(tgen):
    """leaf1 and leaf2 have a host on their segment. What leaf2 says of it, by
    proxy, active and by proxy again, is for leaf1's zebra: leaf3 gets one
    UPDATE of the host from leaf1 and no other."""
    leaf1, leaf2, leaf3 = (tgen.gears[name] for name in LEAVES)
    segment_at_leaf1(tgen)
    before = updates_from(leaf3, "192.168.1.1")

    port_learns(leaf1, HOST_MAC)
    expect(mac_is(leaf3, HOST_MAC, type="remote"), "the host at leaf3")
    expect(mac_is(leaf1, HOST_MAC, peerProxy=True, peerActive=None), "leaf2 by proxy")
    port_learns(leaf2, HOST_MAC)
    expect(mac_is(leaf1, HOST_MAC, peerActive=True), "the host active at leaf2")
    leaf2.cmd_raises("bridge fdb del %s dev hostbond1 master vlan 1" % HOST_MAC)
    expect(mac_is(leaf1, HOST_MAC, peerProxy=True, peerActive=None), "by proxy again")

    # behind all that leaf1 had to say before it
    port_learns(leaf1, MARKER_MAC)
    expect(mac_is(leaf3, MARKER_MAC, type="remote"), "the second host at leaf3")
    sent = updates_from(leaf3, "192.168.1.1") - before
    assert sent == 2, "leaf1 sent %d UPDATEs for two hosts" % sent


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
