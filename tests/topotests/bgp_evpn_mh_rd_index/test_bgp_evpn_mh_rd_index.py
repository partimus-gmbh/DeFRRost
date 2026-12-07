#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
EVPN objects of a classic bgpd (r1) made while no RD index is free, seen
at the peer r2: they send nothing under the zero RD or another holder's
RD, and each originates under an RD of its own once an index is free.

The index space is filled with a test-only holder: "test bgp rd-index
hold-free" holds every index an allocation would give, "test bgp rd-index
release all" gives them back (bgpd/bgp_rd_index.c). The base instance
holds its index from before the fill.

While the space is full r1 gets:
- the Ethernet segment es-id 1 on hostbond1 (in VLAN 100 of br0): its
  fragment has no index;
- VNI 100 (vx100, VLAN 100 of br0): a classic L2VNI without an index;
- VNI 200 (vx200, VLAN 200 of br0) with the configured RD 10.0.0.1:200,
  later removed: it has no index either;
- the tenant RED (VRF RED, L3VNI 4000 on br4000) with a connected prefix
  in RED advertised as an IP prefix route: the tenant instance has no
  index.

r2 is a classic VTEP without VNIs: it only receives.

The tests run in order and each starts from the state the one before left.
"""

import os

import pytest
from lib import topotest
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
ESI = "03:44:38:39:ff:ff:01:00:00:01"
EXPLICIT_RD = "10.0.0.1:200"
RMAC = "52:54:00:00:01:a0"


def build_topo(tgen):
    "r1 and r2 on s1, h1 behind r1 (hostbond1)."
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])
    tgen.add_host("h1", "10.10.100.11/24", "via 10.10.100.1")
    switch = tgen.add_switch("s-h1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["h1"])


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    for name in ("r1", "r2"):
        tgen.gears[name].load_frr_config(os.path.join(CWD, "%s/frr.conf" % name))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def expect(check, what, count=60, wait=1):
    "Run check until it answers None (topotest.run_and_expect()), else fail."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


#
# what the routers show
#


def check_session(tgen):
    out = tgen.gears["r2"].vtysh_cmd("show bgp neighbors 192.168.1.1 json", isjson=True)
    state = out.get("192.168.1.1", {}).get("bgpState")
    return None if state == "Established" else "r2 to r1: %s" % state


def routes_at(router):
    """router's EVPN table: {rd: [prefix]}. r2 originates nothing, so
    every route at r2 is r1's."""
    out = router.vtysh_cmd("show bgp l2vpn evpn route json", isjson=True)
    found = {}
    for rd, entry in out.items():
        if not isinstance(entry, dict):
            continue
        prefixes = [p for p in entry if p.startswith("[")]
        if prefixes:
            found[rd] = sorted(prefixes)
    return found


def rds_at_r2_are(tgen, want):
    "A check: r2 holds routes of r1 under exactly the RDs want."

    def check():
        got = routes_at(tgen.gears["r2"])
        return None if sorted(got) == sorted(want) else "r2 holds %s" % got

    return check


def r1_rd(rd):
    "rd is one of r1's auto RDs, router-id:index with an index."
    admin, _, index = rd.partition(":")
    return admin == LO["r1"] and index.isdigit() and int(index) != 0


def kinds_at_r2(tgen):
    """What r1 sends of the segment and of RED that r2 holds: {kind: set
    of RDs}, the kinds es (type 4), ead-es (type 1 of the segment, tag
    4294967295) and rt5 (the prefix of RED)."""
    kinds = {}
    for rd, prefixes in routes_at(tgen.gears["r2"]).items():
        for p in prefixes:
            if p.startswith("[4]:") and ESI in p:
                kind = "es"
            elif p.startswith("[1]:[4294967295]:") and ESI in p:
                kind = "ead-es"
            elif p.startswith("[5]:") and "10.99.0.0" in p:
                kind = "rt5"
            else:
                continue
            kinds.setdefault(kind, set()).add(rd)
    return kinds


def r1_shows(r1):
    """r1 knows the objects made while the space is full: VNIs 100 and 200
    live, the segment, the L3VNI of RED. None if so, else what is missing."""
    missing = []
    for vni in (100, 200):
        out = r1.vtysh_cmd("show bgp l2vpn evpn vni %d json" % vni, isjson=True)
        if out.get("inKernel") != "True":
            missing.append("VNI %d live: %s" % (vni, out))
    segments = r1.vtysh_cmd("show bgp l2vpn evpn es json", isjson=True) or []
    if not any(es.get("esi") == ESI for es in segments):
        missing.append("the segment: %s" % segments)
    out = r1.vtysh_cmd("show bgp vrf RED json", isjson=True)
    if out.get("vrfName") != "RED":
        missing.append("the tenant instance: %s" % out)
    out = r1.vtysh_cmd("show evpn vni 4000 json", isjson=True)
    if out.get("vni") != 4000 or out.get("state") != "Up":
        missing.append("the L3VNI 4000 in zebra: %s" % out)
    return "; ".join(missing) or None


def rds_agree(tgen, want=None):
    """A check: r1 originates under the RDs want (any, when None) and r2
    holds r1's routes under exactly those RDs. r1's own table shows at
    once what it originates, r2's what reached it."""

    def check():
        at_r1 = sorted(routes_at(tgen.gears["r1"]))
        at_r2 = sorted(routes_at(tgen.gears["r2"]))
        if want is not None and at_r1 != sorted(want):
            return "r1 originates under %s, not %s" % (at_r1, sorted(want))
        if at_r2 != at_r1:
            return "r2 holds %s, r1 originates under %s" % (at_r2, at_r1)
        return None

    return check


#
# the kernel and the configuration of the objects
#


def make_devices(r1):
    "VRF RED with L3VNI 4000 and a connected prefix, br0 with VNIs 100, 200, hostbond1."
    r1.cmd_raises("ip link add RED type vrf table 10")
    r1.cmd_raises("ip link set RED up")
    r1.cmd_raises("ip link add lored type dummy")
    r1.cmd_raises("ip link set lored master RED")
    r1.cmd_raises("ip addr add 10.99.0.1/24 dev lored")
    r1.cmd_raises("ip link set lored up")
    r1.cmd_raises("ip link add br4000 address %s type bridge stp_state 0" % RMAC)
    r1.cmd_raises("ip link set br4000 master RED")
    r1.cmd_raises("ip link set br4000 up")
    r1.cmd_raises(
        "ip link add vx4000 type vxlan id 4000 dstport 4789 local %s nolearning"
        % LO["r1"]
    )
    r1.cmd_raises("ip link set vx4000 master br4000 addrgenmode none")
    r1.cmd_raises("ip link set vx4000 up")

    r1.cmd_raises("ip link add br0 type bridge vlan_filtering 1 stp_state 0")
    r1.cmd_raises("ip link set br0 up")
    for vni in (100, 200):
        r1.cmd_raises("bridge vlan add vid %d dev br0 self" % vni)
        r1.cmd_raises(
            "ip link add vx%d type vxlan id %d dstport 4789 local %s nolearning"
            % (vni, vni, LO["r1"])
        )
        r1.cmd_raises("ip link set vx%d master br0 addrgenmode none" % vni)
        r1.cmd_raises("bridge vlan del vid 1 dev vx%d" % vni)
        r1.cmd_raises("bridge vlan add vid %d pvid untagged dev vx%d" % (vni, vni))
        r1.cmd_raises("ip link set vx%d up" % vni)
    r1.cmd_raises("ip link add hostbond1 type bond mode active-backup")
    r1.cmd_raises("ip link set r1-eth1 down")
    r1.cmd_raises("ip link set r1-eth1 master hostbond1")
    r1.cmd_raises("ip link set hostbond1 master br0")
    r1.cmd_raises("bridge vlan del vid 1 dev hostbond1")
    r1.cmd_raises("bridge vlan add vid 100 dev hostbond1")
    r1.cmd_raises("ip link set hostbond1 up")
    r1.cmd_raises("ip link set r1-eth1 up")


OBJECTS_CONFIG = (
    """configure terminal
vrf RED
 vni 4000
exit-vrf
interface hostbond1
 evpn mh es-id 1
 evpn mh es-sys-mac 44:38:39:ff:ff:01
exit
router bgp 65000
 address-family l2vpn evpn
  vni 200
   rd %s
  exit-vni
 exit-address-family
exit
router bgp 65000 vrf RED
 bgp router-id 10.0.0.1
 address-family ipv4 unicast
  redistribute connected
 exit-address-family
 address-family l2vpn evpn
  advertise ipv4 unicast
 exit-address-family
exit
"""
    % EXPLICIT_RD
)


#
# the tests
#


def test_session(tgen):
    "r1 and r2 peer, r1 sends nothing yet."
    expect(lambda: check_session(tgen), "no session", count=90)
    assert routes_at(tgen.gears["r2"]) == {}, routes_at(tgen.gears["r2"])


def test_fill(tgen):
    "The test holder takes every free index."
    out = tgen.gears["r1"].vtysh_cmd("test bgp rd-index hold-free")
    assert "indexes held by the test holder" in out, out
    count = int(out.split()[0])
    assert count > 65000, "only %d indexes held: %s" % (count, out)


def test_objects_without_index_send_nothing(tgen):
    """The segment, VNIs 100 and 200 and the tenant RED are made: r1 knows
    them all, r2 holds VNI 200's RT-3 under its configured RD and nothing
    else, and r1 originates under no other RD (none under the zero RD)."""
    r1 = tgen.gears["r1"]
    make_devices(r1)
    r1.vtysh_cmd(OBJECTS_CONFIG)
    expect(lambda: r1_shows(r1), "r1 does not have the objects", count=90)
    expect(
        rds_at_r2_are(tgen, [EXPLICIT_RD]),
        "VNI 200 not under its configured RD alone",
        count=90,
    )
    expect(rds_agree(tgen, [EXPLICIT_RD]), "r1 originates under another RD")


def test_explicit_rd_removed_sends_nothing(tgen):
    """VNI 200's configured RD is removed while it has no index: r2 loses
    its RT-3 and gets nothing under the zero RD in its place."""
    r1 = tgen.gears["r1"]
    r1.vtysh_cmd(
        "configure terminal\nrouter bgp 65000\naddress-family l2vpn evpn\n"
        "vni 200\nno rd %s\n" % EXPLICIT_RD
    )
    expect(rds_at_r2_are(tgen, []), "r2 keeps routes of r1")
    out = r1.vtysh_cmd("show bgp l2vpn evpn vni 200 json", isjson=True)
    assert out.get("inKernel") == "True", "VNI 200 went down: %s" % out
    expect(rds_agree(tgen, []), "r1 originates under another RD")


def test_release_brings_each_object_up(tgen):
    """The test holder gives its indexes back: with no commit in between,
    r2 gets the RT-3 of VNIs 100 and 200, the ES route and the EAD per ES
    route of the segment and the IP prefix route of RED, each under one of
    r1's RDs with an index, VNIs 100 and 200 and RED each under its own;
    nothing under the zero RD."""
    r1 = tgen.gears["r1"]
    r1.vtysh_cmd("test bgp rd-index release all")

    def all_up():
        kinds = kinds_at_r2(tgen)
        rds = routes_at(tgen.gears["r2"])
        bad = [rd for rd in rds if not r1_rd(rd)]
        if bad:
            return "r2 holds routes under %s: %s" % (bad, rds)
        missing = [k for k in ("es", "ead-es", "rt5") if len(kinds.get(k, ())) != 1]
        rt3 = [
            rd
            for rd, prefixes in rds.items()
            if any(p.startswith("[3]:") for p in prefixes)
        ]
        if len(rt3) != 2:
            missing.append("RT-3 of VNIs 100 and 200 under two RDs: %s" % rt3)
        if missing:
            return "missing at r2: %s (%s)" % (missing, kinds)
        if kinds["rt5"] & set(rt3):
            return "RED's RD %s is a VNI's: %s" % (kinds["rt5"], rt3)
        if kinds["es"] != kinds["ead-es"]:
            return "the ES route and the EAD per ES route under %s and %s" % (
                kinds["es"],
                kinds["ead-es"],
            )
        return None

    expect(all_up, "not every object up after the release", count=90)
    expect(rds_agree(tgen), "r2 does not hold what r1 originates")


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
