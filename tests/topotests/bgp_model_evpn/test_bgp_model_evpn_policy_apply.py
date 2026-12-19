#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
With a model bgpd (r1: zebra, mgmtd, bgpd --model): settings of a bridge
domain that change together in one commit act together, each changed one
in full, and what the commit's release originates does not depend on the
order of its acts.

r2 is a VTEP, the observer: r1's routes are
read in r2's EVPN table by RD. r1 has the tenant RED (VRF RED) with the
bridge domains bd100 and bd200 (VNIs 100 and 200, br100 and br200 in VRF
RED). A host behind br100 never sends: its MAC is a static entry of r1's
bridge on r1-eth1, so nothing but bgpd's own acts brings its route to r2
again.

The tests run in order and each starts from the state the one before left.
"""

import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import edits_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from services_lib import BGP, join, merge_base, tenant, with_base

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
SILENT_MAC = "00:00:5e:00:53:31"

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


def as2_rd(number):
    return {"as2": {"administrator": 65000, "assigned-number": number}}


def bd(vni, rd=None, export=None, flooding=None):
    """The bridge domain bd<vni> with its RD (as2 65000:rd), its manual
    export route targets (65000:N for N in export) and its flooding."""
    evpn = {"vni": vni}
    if rd is not None:
        evpn["rd"] = as2_rd(rd)
    if export:
        values = [{"global-admin": 65000, "local-admin": n} for n in export]
        evpn["route-target"] = {"export": {"as2": values}}
    if flooding:
        evpn["flooding"] = flooding
    return {"name": "bd%d" % vni, "domain": [{"name": "dc", "evpn": evpn}]}


def services(*bds, domain_evpn=None):
    "The domain dc and the tenant RED with the bridge domains bds."
    domain = {"name": "dc", "transport": {"vxlan": {}}, "underlay-vrf": "default"}
    if domain_evpn:
        domain["evpn"] = domain_evpn
    return join({MODULE: {"domain": [domain]}}, tenant("RED", vpls=bds))


def add_vni(router, vni, vrf):
    "A traditional VXLAN device for vni in a bridge br<vni> of its own in vrf."
    router.cmd_raises("ip link add br%d type bridge" % vni)
    router.cmd_raises("ip link set br%d master %s" % (vni, vrf))
    router.cmd_raises(
        "ip link add vxlan%d type vxlan id %d dstport 4789 local %s nolearning"
        % (vni, vni, LO[router.name])
    )
    router.cmd_raises("ip link set vxlan%d master br%d addrgenmode none" % (vni, vni))
    router.cmd_raises("ip link set br%d up" % vni)
    router.cmd_raises("ip link set vxlan%d up" % vni)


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
    for vni in (100, 200):
        add_vni(r1, vni, "RED")
    r1.cmd_raises("ip link set r1-eth1 master br100")
    r1.cmd_raises("ip link set r1-eth1 up")
    r1.cmd_raises("bridge fdb add %s dev r1-eth1 master static" % SILENT_MAC)
    r1.load_frr_config(
        os.path.join(CWD, "policy_apply/r1/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    tgen.gears["r2"].load_frr_config(
        os.path.join(CWD, "policy_apply/r2/frr.conf"),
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


def r1_routes_at_r2(tgen, kind, needle):
    """r1's routes of type kind (multicast, macip) in r2's EVPN table whose
    prefix holds needle: {rd: [extended community strings of each path]}."""
    out = tgen.gears["r2"].vtysh_cmd(
        "show bgp l2vpn evpn route type %s json" % kind, isjson=True
    )
    found = {}
    for rd, entry in out.items():
        if not isinstance(entry, dict):
            continue
        for prefix, routes in entry.items():
            if prefix.startswith("[") and needle in prefix:
                found.setdefault(rd, []).extend(ecoms_of(routes))
    return found


def rt3_rds(tgen, rds):
    "A check: r1's RT-3 routes at r2 are under exactly the RDs rds."

    def check():
        got = sorted(r1_routes_at_r2(tgen, "multicast", LO["r1"]))
        return (
            None if got == sorted(rds) else "RT-3 of r1 under %s, not %s" % (got, rds)
        )

    return check


def mac_rds(tgen, rds):
    "A check: the silent host's RT-2 at r2 is under exactly the RDs rds."

    def check():
        got = sorted(r1_routes_at_r2(tgen, "macip", SILENT_MAC))
        return (
            None
            if got == sorted(rds)
            else "the host's RT-2 under %s, not %s" % (got, rds)
        )

    return check


def both_carry(tgen, rd, want, gone=None):
    """A check: under rd at r2 r1's RT-3 and the silent host's RT-2 are
    there, every path of each with the route target want and without gone."""

    def check():
        for kind, needle in (("multicast", LO["r1"]), ("macip", SILENT_MAC)):
            ecoms = r1_routes_at_r2(tgen, kind, needle).get(rd)
            if not ecoms:
                return "no %s route of r1 under %s" % (kind, rd)
            for ecom in ecoms:
                rts = ecom.split()
                if want not in rts or (gone and gone in rts):
                    return "%s route under %s: %s" % (kind, rd, ecom)
        return None

    return check


def check_session(tgen):
    out = tgen.gears["r2"].vtysh_cmd("show bgp neighbors 192.168.1.1 json", isjson=True)
    state = out.get("192.168.1.1", {}).get("bgpState")
    return None if state == "Established" else "r2 to r1: %s" % state


def check_backend(r1):
    out = r1.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


def put(r1, tree):
    "The services tree becomes tree beside the BGP of vrf default, in one commit."
    edits_ok(r1, with_base(tree, BASE))


def log_length(router):
    "The length of bgpd's log of router, to read what comes after."
    return len(router.run("cat %s/bgpd.log" % router.gearlogdir))


def log_since(router, at):
    "The lines of bgpd's log of router from the length at on."
    return router.run("cat %s/bgpd.log" % router.gearlogdir)[at:].splitlines()


#
# the tests
#


def test_base_instance_and_bridge_domains(tgen):
    """The base instance, its neighbor r2, bd100 and bd200: r2 has r1's
    RT-3 of both and the silent host's RT-2 under their auto RDs."""
    r1 = tgen.gears["r1"]
    expect(lambda: check_backend(r1), "bgpd is no backend")
    merge_base(r1, BASE)
    expect(lambda: check_session(tgen), "no session", count=90)
    put(r1, services(bd(100), bd(200)))
    expect(
        rt3_rds(tgen, ["10.0.0.1:100", "10.0.0.1:200"]), "RT-3 of 100 and 200", count=90
    )
    expect(mac_rds(tgen, ["10.0.0.1:100"]), "the silent host at r2", count=90)


def test_rd_and_export_route_target_in_one_commit(tgen):
    """bd100's RD and its export route target changed in one commit
    (65000:1 with 65000:1001 to 65000:2 with 65000:1002): r2 has bd100's
    RT-3 and the host's RT-2 under the new RD only, each with the new route
    target and without the old one."""
    r1 = tgen.gears["r1"]
    put(r1, services(bd(100, rd=1, export=[1001]), bd(200)))
    expect(both_carry(tgen, "65000:1", "RT:65000:1001"), "the first RD and RT")
    put(r1, services(bd(100, rd=2, export=[1002]), bd(200)))
    expect(
        both_carry(tgen, "65000:2", "RT:65000:1002", "RT:65000:1001"),
        "the new RD with the new RT only",
    )
    expect(rt3_rds(tgen, ["65000:2", "10.0.0.1:200"]), "RT-3 of 100 under one RD")
    expect(mac_rds(tgen, ["65000:2"]), "the host under one RD")


def test_rd_and_head_end_replication_in_one_commit(tgen):
    """bd100 with flooding disable under 65000:3: the host's RT-2 at r2, no
    RT-3 of 100. In one commit the RD 65000:4 and flooding unset (the
    domain's head-end replication): r2 has the RT-3 and the silent host's
    RT-2 under 65000:4, nothing under 65000:3."""
    r1 = tgen.gears["r1"]
    put(r1, services(bd(100, rd=3, flooding="disable"), bd(200)))
    expect(mac_rds(tgen, ["65000:3"]), "the host under 65000:3")
    expect(rt3_rds(tgen, ["10.0.0.1:200"]), "no RT-3 of 100 with flooding disable")
    put(r1, services(bd(100, rd=4), bd(200)))
    expect(rt3_rds(tgen, ["65000:4", "10.0.0.1:200"]), "RT-3 of 100 under 65000:4")
    expect(mac_rds(tgen, ["65000:4"]), "the silent host under 65000:4")


def test_domain_flooding_walks_the_vnis_once(tgen):
    """The domain's flooding disabled in one commit changes the flooding of
    bd100 and bd200: r1 walks its VNIs once (one line "BUM handling" per
    VNI in its log), r2 loses both RT-3. Unset: both back."""
    r1 = tgen.gears["r1"]
    put(r1, services(bd(100), bd(200)))
    expect(rt3_rds(tgen, ["10.0.0.1:100", "10.0.0.1:200"]), "RT-3 of 100 and 200")
    at = log_length(r1)
    put(r1, services(bd(100), bd(200), domain_evpn={"flooding": "disable"}))
    expect(rt3_rds(tgen, []), "RT-3 with the domain's flooding disable")
    lines = log_since(r1, at)
    for vni in (100, 200):
        text = "L2VPN EVPN BUM handling for VNI %d is " % vni
        walks = sum(1 for line in lines if text in line)
        assert walks == 1, "VNI %d walked %d times in one commit" % (vni, walks)
    put(r1, services(bd(100), bd(200)))
    expect(rt3_rds(tgen, ["10.0.0.1:100", "10.0.0.1:200"]), "RT-3 of 100 and 200 back")
    expect(mac_rds(tgen, ["10.0.0.1:100"]), "the silent host back")


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
