#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Two objects of a model bgpd (r1: zebra, mgmtd, bgpd --model) with one RD
value: the one that holds the RD's index publishes under it, the other is
in RD conflict, stays live and publishes nothing. Whatever the blocked one
does, it withdraws nothing of the holder's: seen at the peer r2.

The base instance writes no router-id: bgpd runs with zebra's, 10.0.0.1
(r1's loopback), so the commit rules accept a configured RD that is
router-id:index of an automatic RD, and bgpd keeps the two apart at
runtime. r1 has the tenant RED with:

- bd100 (VNI 100, br100, automatic RD 10.0.0.1:100), the holder: the
  silent hosts behind it are static entries of vb100, the bridge under
  br100 (MAC/IP routes), its RT-3, and hostbond1 in vb100 is an Ethernet
  segment (an EAD per EVI route for VNI 100),
- bd200 (VNI 200, br200, the configured RD 10.0.0.1:100): in RD conflict
  with bd100. Its RT-3 has the same key as bd100's (the same originator
  address),
- bd300 (VNI 300, br300), made later with the configured RD that the
  segment's fragment has: bd300 publishes under it, the segment's EAD per
  ES route is under another RD from then on.

The blocked bridge domain's RD is edited away and back, its VXLAN device
is removed, it is removed from the tree: r2 keeps every route of the
holder each time. A marker that r1 sends after the step (a route of its
own, a host of bd100) is at r2 before the check: one session, in order.

The tests run in order and each starts from the state the one before left.
"""

import json
import os
import sys

import pytest
from lib import topotest
from lib.evpn_segment import add_segment_bridge
from lib.mgmt_edit import edits_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from services_lib import DC, join, merge_base, tenant, with_base

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
HOLDER_RD = "10.0.0.1:100"
# the segment of r1's hostbond1, as its frr.conf has it
ESI = "03:44:38:39:ff:ff:01:00:00:01"
EAD_EVI_TAG = "[1]:[0]:"
EAD_ES_TAG = "[1]:[4294967295]:"
# hosts behind bd100 that never send: static entries in r1's vb100
HOST_MACS = [
    "00:00:5e:00:53:51",
    "00:00:5e:00:53:52",
    "00:00:5e:00:53:53",
    "00:00:5e:00:53:54",
]

# the base instance without a router-id: bgpd takes zebra's
BASE = {
    "frr-bgp:bgp": {
        "autonomous-system": 65000,
        "neighbor-defaults": {
            "timers": {"connect-retry": 1},
            "address-family": {
                "ipv4-unicast": {"admin-state": "disable"},
                "l2vpn-evpn": {"admin-state": "enable"},
            },
        },
        "neighbor": [{"address": "192.168.1.2", "remote-as": 65000}],
    }
}


def ipv4_rd(address, number):
    return {"rd": {"ipv4": {"administrator": address, "assigned-number": number}}}


def vpls(name, vni, rd=None):
    "The bridge domain name with vni and the RD rd (None: automatic)."
    evpn = {"vni": vni}
    evpn.update(rd or {})
    return {"name": name, "domain": [{"name": "dc", "evpn": evpn}]}


def services(*bds):
    "The domain dc and the tenant RED with the bridge domains bds."
    return join({MODULE: {"domain": [DC]}}, tenant("RED", vpls=bds))


def bd100():
    return vpls("bd100", 100)


def bd200(number=100):
    "bd200 with the configured RD 10.0.0.1:number."
    return vpls("bd200", 200, ipv4_rd(LO["r1"], number))


def bd300(number):
    "bd300 with the configured RD 10.0.0.1:number."
    return vpls("bd300", 300, ipv4_rd(LO["r1"], number))


def add_vni(router, vni, vrf=None):
    "A traditional VXLAN device for vni in a bridge br<vni> of its own."
    router.cmd_raises("ip link add br%d type bridge" % vni)
    if vrf:
        router.cmd_raises("ip link set br%d master %s" % (vni, vrf))
    router.cmd_raises(
        "ip link add vxlan%d type vxlan id %d dstport 4789 local %s nolearning"
        % (vni, vni, LO[router.name])
    )
    router.cmd_raises("ip link set vxlan%d master br%d addrgenmode none" % (vni, vni))
    router.cmd_raises("ip link set br%d up" % vni)
    router.cmd_raises("ip link set vxlan%d up" % vni)


def add_silent_host(router, index):
    "The static entry of HOST_MACS[index] on a dummy device of its own in vb100."
    name = "host%d" % index
    router.cmd_raises("ip link add %s type dummy" % name)
    router.cmd_raises("ip link set %s master vb100" % name)
    router.cmd_raises("ip link set %s up" % name)
    router.cmd_raises(
        "bridge fdb add %s dev %s master static" % (HOST_MACS[index], name)
    )


def build_topo(tgen):
    "r1 and r2 on s1, r1's access port r1-eth1 on s2."
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])
    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r1"])


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add RED type vrf table 10")
    r1.cmd_raises("ip link set RED up")
    add_segment_bridge(r1, 100, LO["r1"], "RED")
    for vni in (200, 300):
        add_vni(r1, vni, "RED")
    r1.cmd_raises("ip link add hostbond1 type bond mode active-backup")
    r1.cmd_raises("ip link set r1-eth1 down")
    r1.cmd_raises("ip link set r1-eth1 master hostbond1")
    r1.cmd_raises("ip link set hostbond1 master vb100")
    r1.cmd_raises("ip link set hostbond1 up")
    r1.cmd_raises("ip link set r1-eth1 up")
    r1.load_frr_config(
        os.path.join(CWD, "rd_conflict_owner/r1/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    tgen.gears["r2"].load_frr_config(
        os.path.join(CWD, "rd_conflict_owner/r2/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def expect(check, what, count=60, wait=1):
    "Run check until it answers None (topotest.run_and_expect()), else fail."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def holds(check, what):
    "check answers None now, else fail."
    result = check()
    assert result is None, "%s: %s" % (what, result)


#
# what the routers show
#


def check_session(tgen):
    out = tgen.gears["r2"].vtysh_json("show bgp neighbors 192.168.1.1 json") or {}
    state = out.get("192.168.1.1", {}).get("bgpState")
    return None if state == "Established" else "r2 to r1: %s" % state


def check_backend(r1):
    out = r1.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


def nexthops_of(node):
    "The next hop addresses anywhere in node."
    got = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "nexthops" and isinstance(value, list):
                got += [n.get("ip") for n in value if isinstance(n, dict)]
            else:
                got += nexthops_of(value)
    elif isinstance(node, list):
        for value in node:
            got += nexthops_of(value)
    return got


def r1_routes_at_r2(tgen, kind):
    """r1's routes of type kind in r2's EVPN table: {rd: sorted prefixes},
    r1's by its VTEP address in the prefix or as the next hop. None where
    r2's bgpd did not answer (its answer counts its prefixes, numPrefix)."""
    out = tgen.gears["r2"].vtysh_json("show bgp l2vpn evpn route type %s json" % kind)
    if out is None or "numPrefix" not in out:
        return None
    found = {}
    for rd, entry in out.items():
        if not isinstance(entry, dict):
            continue
        for prefix, routes in entry.items():
            if not prefix.startswith("["):
                continue
            if LO["r1"] in prefix or LO["r1"] in nexthops_of(routes):
                found.setdefault(rd, []).append(prefix)
    return {rd: sorted(prefixes) for rd, prefixes in found.items()}


def holder_routes(tgen, macs):
    """A check: r2 has bd100's routes under 10.0.0.1:100: its RT-3, the
    MAC routes of exactly the hosts macs, the EAD per EVI route of the
    segment."""

    def check():
        rt3 = r1_routes_at_r2(tgen, "multicast")
        macip = r1_routes_at_r2(tgen, "macip")
        ead = r1_routes_at_r2(tgen, "ead")
        if rt3 is None or macip is None or ead is None:
            return "no answer of r2's bgpd"
        got_rt3 = rt3.get(HOLDER_RD, [])
        if len(got_rt3) != 1:
            return "RT-3 of r1 under %s: %s" % (HOLDER_RD, got_rt3)
        got_macs = sorted(
            mac for mac in HOST_MACS if any(mac in p for p in macip.get(HOLDER_RD, []))
        )
        if got_macs != sorted(macs):
            return "host MACs under %s: %s, not %s" % (HOLDER_RD, got_macs, macs)
        evi = [
            p for p in ead.get(HOLDER_RD, []) if p.startswith(EAD_EVI_TAG) and ESI in p
        ]
        if len(evi) != 1:
            return "EAD per EVI routes under %s: %s" % (HOLDER_RD, evi)
        return None

    return check


def ead_es_rds(tgen):
    "The RDs of r1's EAD per ES routes of the segment at r2, None: no answer."
    ead = r1_routes_at_r2(tgen, "ead")
    if ead is None:
        return None
    return sorted(
        rd
        for rd, prefixes in ead.items()
        if any(p.startswith(EAD_ES_TAG) and ESI in p for p in prefixes)
    )


def rt3_rds(tgen):
    "The RDs of r1's RT-3 routes at r2, None: no answer."
    rt3 = r1_routes_at_r2(tgen, "multicast")
    return None if rt3 is None else sorted(rt3)


def rds_are(what, get, want):
    "A check: get() answers the RDs want."

    def check():
        got = get()
        if got is None:
            return "no answer of r2's bgpd"
        return (
            None if got == sorted(want) else "%s under %s, not %s" % (what, got, want)
        )

    return check


def vni_has(r1, vni, **fields):
    "A check: r1's bgpd shows vni with fields."

    def check():
        out = r1.vtysh_json("show bgp l2vpn evpn vni %d json" % vni)
        if out is None:
            return "no answer of r1's bgpd"
        return topotest.json_cmp(out, fields)

    return check


def fragment_rds(r1):
    """The RDs of the fragments of the segment ESI at r1 (show bgp l2vpn evpn
    es detail json, a list of segments, each with its fragments), None
    where bgpd's answer is no such list."""
    output = r1.vtysh_cmd("show bgp l2vpn evpn es detail json")
    try:
        segments = json.loads(output)
    except ValueError:
        return None
    if not isinstance(segments, list):
        return None
    for segment in segments:
        if isinstance(segment, dict) and segment.get("esi") == ESI:
            return [
                f.get("rd") for f in segment.get("fragments", []) if isinstance(f, dict)
            ]
    return []


def host_marker(tgen, index, macs):
    """A host of bd100 that r1 publishes now, at r2 with the routes of
    macs: what r1 sent before is at r2 (one session, in order)."""
    add_silent_host(tgen.gears["r1"], index)
    expect(
        rds_are(
            "the marker host",
            lambda: sorted(
                rd
                for rd, prefixes in (r1_routes_at_r2(tgen, "macip") or {}).items()
                if any(HOST_MACS[index] in p for p in prefixes)
            ),
            [HOLDER_RD],
        ),
        "the marker host did not reach r2",
        count=90,
    )
    return macs + [HOST_MACS[index]]


#
# the tests
#

FRAGMENT = {}
MOVED = {}
MACS = []


def test_holder_and_blocked(tgen):
    """bd100 holds 10.0.0.1:100: r2 has its RT-3, its host's MAC route and
    the EAD per EVI route of the segment under it, and the segment's EAD
    per ES route under the fragment's RD. bd200 is live in RD conflict with
    bd100."""
    r1 = tgen.gears["r1"]
    expect(lambda: check_backend(r1), "bgpd is no backend")
    merge_base(r1, BASE)
    edits_ok(r1, with_base(services(bd100(), bd200()), BASE))
    expect(lambda: check_session(tgen), "no session", count=90)
    add_silent_host(r1, 0)
    MACS.append(HOST_MACS[0])
    expect(holder_routes(tgen, MACS), "bd100's routes", count=90)
    expect(
        vni_has(
            r1,
            200,
            inKernel="True",
            modelReason="RD conflict",
            rdConflict={"rd": HOLDER_RD, "heldBy": "vpls bd100"},
        ),
        "bd200 not live in RD conflict",
    )

    def fragment():
        rds = fragment_rds(r1)
        if rds is None:
            return "no answer of r1's bgpd"
        auto = [rd for rd in rds if rd and rd.startswith(LO["r1"] + ":")]
        if len(auto) != 1:
            return "fragments of the segment: %s, not one with an RD of 10.0.0.1" % rds
        FRAGMENT["rd"] = auto[0]
        return None

    expect(fragment, "no ES fragment")
    expect(
        rds_are("EAD per ES", lambda: ead_es_rds(tgen), [FRAGMENT["rd"]]),
        "no EAD per ES route under the fragment's RD",
        count=90,
    )


def test_rd_edit_of_the_blocked_bridge_domain(tgen):
    """bd200's RD edited to 10.0.0.1:300: it holds that one and publishes
    its RT-3 under it (the marker), and r2 keeps bd100's routes under
    10.0.0.1:100. Edited back: bd200 is in RD conflict again, its RT-3
    under 10.0.0.1:300 is withdrawn (the marker), bd100's stay."""
    r1 = tgen.gears["r1"]
    edits_ok(r1, with_base(services(bd100(), bd200(300)), BASE))
    expect(
        rds_are("RT-3 of r1", lambda: rt3_rds(tgen), [HOLDER_RD, "10.0.0.1:300"]),
        "bd200's RT-3 under its own RD",
        count=90,
    )
    holds(holder_routes(tgen, MACS), "the RD edit took bd100's routes")

    edits_ok(r1, with_base(services(bd100(), bd200()), BASE))
    expect(
        rds_are("RT-3 of r1", lambda: rt3_rds(tgen), [HOLDER_RD]),
        "bd200's RT-3 stays under the RD it left",
        count=90,
    )
    expect(
        vni_has(r1, 200, inKernel="True", modelReason="RD conflict"),
        "bd200 not in RD conflict again",
    )
    holds(holder_routes(tgen, MACS), "bd200's conflict took bd100's routes")


def test_device_of_the_blocked_bridge_domain_removed(tgen):
    """bd200's VXLAN device deleted: bd200 is no longer live, r2 keeps
    bd100's routes (after a marker host of bd100)."""
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link del vxlan200")
    expect(vni_has(r1, 200, inKernel="False"), "bd200 still live")
    MACS[:] = host_marker(tgen, 1, MACS)
    holds(holder_routes(tgen, MACS), "bd200's device took bd100's routes")


def test_blocked_bridge_domain_removed_from_the_tree(tgen):
    """bd200 removed from the tree: r2 keeps bd100's routes (after a
    marker host of bd100)."""
    r1 = tgen.gears["r1"]
    edits_ok(r1, with_base(services(bd100()), BASE))
    expect(
        lambda: None
        if r1.vtysh_json("show bgp l2vpn evpn vni 200 json") == {}
        else "VNI 200 stays in bgpd",
        "bd200 not removed",
    )
    MACS[:] = host_marker(tgen, 2, MACS)
    holds(holder_routes(tgen, MACS), "bd200's removal took bd100's routes")


def test_configured_rd_of_a_fragment(tgen):
    """bd300 with the configured RD that the segment's fragment has: r2 has
    its RT-3 under it and the EAD per ES route under another RD of r1
    alone. bd300's RD edited to 10.0.0.1:301: the EAD per ES route stays
    where it is, and r2 keeps bd100's routes both times."""
    r1 = tgen.gears["r1"]
    assert "rd" in FRAGMENT, "the first test found no fragment of the segment"
    number = int(FRAGMENT["rd"].split(":")[1])
    edits_ok(r1, with_base(services(bd100(), bd300(number)), BASE))
    expect(
        rds_are("RT-3 of r1", lambda: rt3_rds(tgen), [HOLDER_RD, FRAGMENT["rd"]]),
        "bd300's RT-3 is not under the RD it was given",
        count=90,
    )
    expect(vni_has(r1, 300, inKernel="True", modelReason="none"), "bd300 blocked")

    def moved():
        rds = ead_es_rds(tgen)
        if rds is None:
            return "no answer of r2's bgpd"
        if len(rds) != 1 or rds[0] == FRAGMENT["rd"]:
            return "EAD per ES route of the segment under %s" % rds
        MOVED["rd"] = rds[0]
        return None

    expect(moved, "the segment did not give its number to bd300")
    holds(holder_routes(tgen, MACS), "bd300 took bd100's routes")
    edits_ok(r1, with_base(services(bd100(), bd300(301)), BASE))
    expect(
        rds_are("RT-3 of r1", lambda: rt3_rds(tgen), [HOLDER_RD, "10.0.0.1:301"]),
        "bd300's RT-3 under its own RD",
        count=90,
    )
    holds(
        rds_are("EAD per ES", lambda: ead_es_rds(tgen), [MOVED["rd"]]),
        "the RD edit moved the fragment's EAD per ES route",
    )
    holds(holder_routes(tgen, MACS), "the RD edit took bd100's routes")


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
