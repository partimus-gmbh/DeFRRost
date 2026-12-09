#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The EAD per ES routes of a local Ethernet segment of a model bgpd (r1:
zebra, mgmtd, bgpd --model) in several bridge domains, seen at the
peer r2: ead-es-route-evi-limit below the number of the
segment's bridge domains, equal to it, above it and unset. r2 holds as
many EAD per ES routes of r1 as the limit splits the bridge domains
into, each under an RD of its own, carrying at most the limit of route
targets, together each bridge domain's route target once, and no route
of an earlier split. And the EAD per EVI route of a bridge domain
follows its VNI being live: the SVI of bd100 moved to the VRF BLUE (the
bridge domain is not live, wrong VRF) takes the route away from r2, a
switch of ead-evi-send off and on meanwhile does not bring it, and the
SVI back in RED brings it again. An EAD per EVI path that bgpd keeps
in a VNI's table after the segment's originator moved and the VNI left
the segment is withdrawn under the old RD at an RD change of its bridge
domain.

r1 has the VLAN-aware bridge br0 with the VLANs 100, 200 and 300, mapped
to the VNIs 100, 200 and 300 by the VXLAN devices vx100, vx200 and vx300,
and hostbond1 in all three VLANs: the segment ESI (r1's frr.conf). r1
declares the tenant RED with the bridge domains bd100, bd200 and bd300.
r2 has no VNI, it only receives.

The tests run in order and each starts from the state the one before left.
"""

import json
import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from services_lib import BGP, with_base

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
DOMAIN = ROOT + "/domain[name='dc']"
LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
VNIS = (100, 200, 300)
# the segment of r1's hostbond1: type 3, es-sys-mac and es-id of r1's frr.conf
ESI = "03:44:38:39:ff:ff:01:00:00:01"
EAD_ES_TAG = "[1]:[4294967295]:"
EAD_EVI_TAG = "[1]:[0]:"

BASE = {
    "frr-bgp:bgp": {
        "autonomous-system": 65000,
        "router-id": "10.0.0.1",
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


def services():
    "The domain dc and the tenant RED with a bridge domain per VNI."
    return {
        MODULE: {
            "domain": [{"name": "dc", "transport": {"vxlan": {}}}],
            "l3vpn": [
                {
                    "name": "RED",
                    "vpls": [
                        {
                            "name": "bd%d" % vni,
                            "domain": [{"name": "dc", "evpn": {"vni": vni}}],
                        }
                        for vni in VNIS
                    ],
                }
            ],
        }
    }


def build_topo(tgen):
    "r1 and r2 on s1, h1 behind r1-eth1 (hostbond1)."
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
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add RED type vrf table 10")
    r1.cmd_raises("ip link set RED up")
    r1.cmd_raises("ip link add br0 type bridge vlan_filtering 1 stp_state 0")
    r1.cmd_raises("ip link set br0 up")
    for vni in VNIS:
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
    for vni in VNIS:
        r1.cmd_raises("bridge vlan add vid %d dev hostbond1" % vni)
    r1.cmd_raises("ip link set hostbond1 up")
    r1.cmd_raises("ip link set r1-eth1 up")
    r1.load_frr_config(
        os.path.join(CWD, "mh_local_es/r1/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    tgen.gears["r2"].load_frr_config(
        os.path.join(CWD, "mh_local_es/r2/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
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


def backend(r1):
    def check():
        out = r1.vtysh_cmd("show mgmt backend-adapter all")
        return None if "bgpd" in out else "bgpd is no backend: %s" % out

    return check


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


def ecoms_of(node):
    "The extended community strings anywhere in node."
    got = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "extendedCommunity" and isinstance(value, dict):
                got.append(value.get("string", ""))
            else:
                got += ecoms_of(value)
    elif isinstance(node, list):
        for value in node:
            got += ecoms_of(value)
    return got


def ead_es_at_r2(tgen):
    """r1's EAD per ES routes of the segment in r2's EVPN table: {rd:
    [route targets of each such route under rd]}. By r1's VTEP address
    as next hop: an EAD route's key carries no VTEP address."""
    out = tgen.gears["r2"].vtysh_cmd(
        "show bgp l2vpn evpn route type ead json", isjson=True
    )
    found = {}
    for rd, entry in out.items():
        if not isinstance(entry, dict):
            continue
        for prefix, routes in entry.items():
            if not prefix.startswith(EAD_ES_TAG) or ESI not in prefix:
                continue
            if LO["r1"] not in nexthops_of(routes):
                continue
            rts = sorted(
                {
                    c[len("RT:") :]
                    for e in ecoms_of(routes)
                    for c in e.split()
                    if c.startswith("RT:")
                }
            )
            found.setdefault(rd, []).append(rts)
    return found


def ead_evi_at_r2(tgen):
    """The RDs of r1's EAD per EVI routes of the segment in r2's EVPN
    table, sorted, None where r2 gave no answer."""
    out = tgen.gears["r2"].vtysh_json("show bgp l2vpn evpn route type ead json")
    if out is None:
        return None
    found = []
    for rd, entry in out.items():
        if not isinstance(entry, dict):
            continue
        for prefix, routes in entry.items():
            if prefix.startswith(EAD_EVI_TAG) and ESI in prefix:
                if LO["r1"] in nexthops_of(routes):
                    found.append(rd)
    return sorted(found)


def bridge_domain(r1, vni):
    """bgpd's VNI vni at r1, None where bgpd gave no answer or no VNI. bgpd
    prints the number of one VNI as a string."""
    out = r1.vtysh_json("show bgp l2vpn evpn vni %d json" % vni)
    return out if out and out.get("vni") == str(vni) else None


def bridge_domain_rts(r1):
    "The export route target of each bridge domain at r1's bgpd, sorted."
    rts = []
    for vni in VNIS:
        out = r1.vtysh_cmd("show bgp l2vpn evpn vni %d json" % vni, isjson=True)
        rts += out.get("exportRts", [])
    return sorted(rts)


def split_as(tgen, limit, base_rd=None):
    """A check: r2 holds ceil(len(VNIS) / limit) EAD per ES routes of r1's
    segment, one per RD, each RD r1's, none with more than limit route
    targets, together each bridge domain's route target once; and one of
    them under base_rd, the RD of the base fragment, when given."""
    r1 = tgen.gears["r1"]
    want = -(-len(VNIS) // limit)

    def check():
        all_rts = bridge_domain_rts(r1)
        if len(all_rts) != len(VNIS):
            return "export RTs of the bridge domains at r1: %s" % all_rts
        found = ead_es_at_r2(tgen)
        if len(found) != want or any(len(r) != 1 for r in found.values()):
            return "%d EAD-ES routes of r1 wanted at r2: %s" % (want, found)
        if any(not rd.startswith(LO["r1"] + ":") for rd in found):
            return "EAD-ES routes under RDs not r1's: %s" % found
        fragments = [rts[0] for rts in found.values()]
        if any(len(rts) > limit for rts in fragments):
            return "a fragment above the limit %d: %s" % (limit, found)
        union = sorted(rt for rts in fragments for rt in rts)
        if union != all_rts:
            return "the fragments carry %s, the bridge domains %s" % (union, all_rts)
        if base_rd and base_rd not in found:
            return "the base fragment's RD %s is gone: %s" % (base_rd, found)
        return None

    return check


#
# the tests
#

DEFAULT_LIMIT = 128
BASE_RD = {}


def test_base_and_bridge_domains(tgen):
    """The base instance, the domain and RED with bd100, bd200, bd300: r2
    has one EAD per ES route of r1's segment with the three route targets
    (the limit unset: 128). Its RD is the base fragment's."""
    r1 = tgen.gears["r1"]
    expect(backend(r1), "bgpd is no backend")
    edit_ok(r1, "merge", BGP, BASE)
    edit_ok(r1, "replace", ROOT, with_base(services(), BASE))
    expect(lambda: check_session(tgen), "no session", count=90)
    expect(split_as(tgen, DEFAULT_LIMIT), "unset", count=90)
    BASE_RD["rd"] = list(ead_es_at_r2(tgen))[0]


@pytest.mark.parametrize(
    "limit",
    [1, 2, 3, 5, 1, None],
    ids=["1", "2", "3", "5", "1-from-one", "unset"],
)
def test_ead_es_route_evi_limit(tgen, limit):
    """ead-es-route-evi-limit set live, each from the split the one before
    left: 1 and 2 below the three bridge domains, 3 equal, 5 above, 1
    again from one fragment, unset. r2 ends with exactly the routes of the
    new split, the base fragment keeps its RD."""
    r1 = tgen.gears["r1"]
    leaf = DOMAIN + "/evpn/multihoming/ead-es-route-evi-limit"
    if limit is None:
        edit_ok(r1, "remove", leaf)
    else:
        mh = {"ead-es-route-evi-limit": limit}
        edit_ok(
            r1,
            "merge",
            ROOT,
            {MODULE: {"domain": [{"name": "dc", "evpn": {"multihoming": mh}}]}},
        )
    expect(
        split_as(tgen, limit or DEFAULT_LIMIT, BASE_RD.get("rd")),
        "ead-es-route-evi-limit %s" % limit,
    )


def ead_evi_rds_are(tgen, rds):
    "A check: r2 holds r1's EAD per EVI routes under exactly rds."

    def check():
        found = ead_evi_at_r2(tgen)
        if found is None:
            return "r2 gave no answer"
        return (
            None
            if found == sorted(rds)
            else "EAD-EVI at r2 %s, wanted %s"
            % (
                found,
                sorted(rds),
            )
        )

    return check


def bd100_is(r1, reason, live):
    "A check: bgpd's bd100 has the reason reason and is live or not."

    def check():
        out = bridge_domain(r1, 100)
        if out is None:
            return "bgpd gave no answer for VNI 100"
        want = {"modelReason": reason, "inKernel": "True" if live else "False"}
        return topotest.json_cmp(out, want)

    return check


def ead_evi_send(r1, value):
    "ead-evi-send of the domain dc set to value, removed where value is None."
    leaf = DOMAIN + "/evpn/multihoming/ead-evi-send"
    if value is None:
        edit_ok(r1, "remove", leaf)
        return
    mh = {"ead-evi-send": value}
    edit_ok(
        r1,
        "merge",
        ROOT,
        {MODULE: {"domain": [{"name": "dc", "evpn": {"multihoming": mh}}]}},
    )


def test_ead_evi_follows_live_vni(tgen):
    """The SVI br0.100 of bd100 in RED, then in BLUE: bd100 is not live
    (wrong VRF) and r2 loses r1's EAD per EVI route of VNI 100, keeps those
    of 200 and 300. ead-evi-send disabled and enabled again: the routes of
    200 and 300 go and come back, the one of 100 stays away. br0.100 back
    in RED: bd100 is live and r2 has the route of 100 again."""
    r1 = tgen.gears["r1"]
    rds = {}
    for vni in VNIS:
        out = bridge_domain(r1, vni)
        assert out and out.get("rd"), "VNI %d at r1: %s" % (vni, out)
        rds[vni] = out["rd"]
    expect(ead_evi_rds_are(tgen, rds.values()), "EAD-EVI of all three")
    try:
        r1.cmd_raises("ip link add BLUE type vrf table 20")
        r1.cmd_raises("ip link set BLUE up")
        r1.cmd_raises("ip link add link br0 name br0.100 type vlan id 100")
        r1.cmd_raises("ip link set br0.100 master RED")
        r1.cmd_raises("ip link set br0.100 up")
        expect(bd100_is(r1, "none", True), "bd100 live with its SVI in RED")
        expect(ead_evi_rds_are(tgen, rds.values()), "EAD-EVI with the SVI")

        r1.cmd_raises("ip link set br0.100 master BLUE")
        expect(bd100_is(r1, "wrong VRF", False), "bd100 not live in BLUE")
        others = [rds[200], rds[300]]
        expect(ead_evi_rds_are(tgen, others), "EAD-EVI of 100 gone")

        ead_evi_send(r1, "disable")
        expect(ead_evi_rds_are(tgen, []), "no EAD-EVI sent")
        ead_evi_send(r1, None)
        expect(ead_evi_rds_are(tgen, others), "EAD-EVI of 200 and 300 back")

        r1.cmd_raises("ip link set br0.100 master RED")
        expect(bd100_is(r1, "none", True), "bd100 live again in RED")
        expect(ead_evi_rds_are(tgen, rds.values()), "EAD-EVI of 100 back")
    finally:
        ead_evi_send(r1, None)
        r1.cmd("ip link del br0.100")
        r1.cmd("ip link del BLUE")
    expect(bd100_is(r1, "none", True), "bd100 live without its SVI")
    expect(ead_evi_rds_are(tgen, rds.values()), "EAD-EVI without the SVI")


def ead_evi_rds_any_nexthop(tgen, name="r2"):
    """The RDs of the segment's EAD per EVI routes in name's EVPN table, by
    any next hop (r2 has r1 as its only peer, r1 has its own routes and
    none of r2), sorted, None where name gave no answer."""
    out = tgen.gears[name].vtysh_json("show bgp l2vpn evpn route type ead json")
    if out is None:
        return None
    found = []
    for rd, entry in out.items():
        if not isinstance(entry, dict):
            continue
        for prefix in entry:
            if prefix.startswith(EAD_EVI_TAG) and ESI in prefix:
                found.append(rd)
    return sorted(found)


def es_originator_is(r1, address):
    "A check: bgpd's local segment has the originator address."

    def check():
        out = r1.vtysh_json("show bgp l2vpn evpn es %s json" % ESI)
        if not isinstance(out, dict):
            return "bgpd gave no answer for the segment: %r" % out
        got = out.get("originator_ip")
        return None if got == address else "originator %s, wanted %s" % (got, address)

    return check


def es_evi_local_gone(r1, vni):
    "A check: bgpd's VNI vni has no local ES-EVI of the segment."

    def check():
        text = r1.vtysh_cmd("show bgp l2vpn evpn es-evi vni %d json" % vni)
        try:
            out = json.loads(text)
        except ValueError:
            out = None
        if not isinstance(out, list):
            return "bgpd gave no answer for the ES-EVIs of %d: %r" % (vni, out)
        for entry in out:
            if entry.get("esi") == ESI and "local" in entry.get("type", []):
                return "VNI %d has a local ES-EVI: %s" % (vni, entry)
        return None

    return check


def es_base_vni(r1):
    "The VNI zebra takes the segments' originator from (show evpn), None."
    out = r1.vtysh_json("show evpn json")
    return out.get("esBaseVni") if isinstance(out, dict) else None


def test_rd_change_withdraws_a_kept_ead_evi(tgen):
    """The local address of the VXLAN device of zebra's base VNI moved from
    10.0.0.1 to 10.0.0.3: the segment's originator moves with it, while
    another VNI V keeps its EAD per EVI path under the old originator. V's
    VLAN taken off hostbond1 then: bgpd looks the path up under the new
    originator and keeps it in V's table. V's RD changed then: neither
    r1's global table nor r2 holds an EAD per EVI route of the segment
    under V's old RD (one r1 kept would go out again at r2's next
    refresh)."""
    r1 = tgen.gears["r1"]
    base = es_base_vni(r1)
    assert base in VNIS, "zebra's base VNI of the segments: %s" % base
    vni = [v for v in VNIS if v != base][0]
    old = bridge_domain(r1, vni)
    assert old and old.get("rd"), "VNI %d at r1: %s" % (vni, old)
    old_rd = old["rd"]
    new_rd = "65000:41"
    rd_path = (
        ROOT + "/l3vpn[name='RED']/vpls[name='bd%d']/domain[name='dc']/evpn/rd" % vni
    )

    def old_rd_gone():
        for name in ("r1", "r2"):
            found = ead_evi_rds_any_nexthop(tgen, name)
            if found is None:
                return "%s gave no answer" % name
            if old_rd in found:
                return "EAD-EVI at %s under %s: %s" % (name, old_rd, found)
        return None

    def rd_is(want):
        def check():
            got = (bridge_domain(r1, vni) or {}).get("rd")
            return None if got == want else "bd%d's RD is %s, not %s" % (vni, got, want)

        return check

    try:
        r1.cmd_raises("ip addr add 10.0.0.3/32 dev lo")
        r1.cmd_raises("ip link set vx%d type vxlan local 10.0.0.3" % base)
        expect(es_originator_is(r1, "10.0.0.3"), "the segment's new originator")
        r1.cmd_raises("bridge vlan del vid %d dev hostbond1" % vni)
        expect(es_evi_local_gone(r1, vni), "VNI %d left the segment" % vni)
        rd = {"as2": {"administrator": 65000, "assigned-number": 41}}
        bd = {
            "name": "bd%d" % vni,
            "domain": [{"name": "dc", "evpn": {"vni": vni, "rd": rd}}],
        }
        edit_ok(r1, "merge", ROOT, {MODULE: {"l3vpn": [{"name": "RED", "vpls": [bd]}]}})
        expect(rd_is(new_rd), "bd%d's new RD" % vni)
        expect(old_rd_gone, "the old RD's EAD per EVI route withdrawn")
    finally:
        edit_ok(r1, "remove", rd_path)
        r1.cmd("bridge vlan add vid %d dev hostbond1" % vni)
        r1.cmd("ip link set vx%d type vxlan local %s" % (base, LO["r1"]))
        r1.cmd("ip addr del 10.0.0.3/32 dev lo")
    expect(es_originator_is(r1, LO["r1"]), "the segment's originator back")


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
