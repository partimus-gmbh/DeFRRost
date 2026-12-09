#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
With a model bgpd (r1: zebra, mgmtd, bgpd --model): the import and export
route-maps of r1's neighbor r2 in l2vpn-evpn. Each binding with its map in
one commit, an edit of the map alone and the binding's removal act inside
the commit that carries them, without a route-map timer and without a
session reset.

r1 has the tenant RED with the bridge domain bd100 (VNI 100), r2 is a
VTEP of VNI 100: each sends the other its
RT-3. The maps set a MED: the import map shows on r2's RT-3 at r1, the
export map on r1's RT-3 at r2.
"""

import json
import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import edit_ok, native_edit_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from services_lib import BGP, MODULE, ROOT, with_base

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
R2 = "192.168.1.2"
RMAP = "/frr-route-map:lib"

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
        "neighbor": [{"address": R2, "remote-as": 65000}],
    }
}

SERVICES = {
    MODULE: {
        "domain": [{"name": "dc", "transport": {"vxlan": {}}}],
        "l3vpn": [
            {
                "name": "RED",
                "vpls": [
                    {"name": "bd100", "domain": [{"name": "dc", "evpn": {"vni": 100}}]}
                ],
            }
        ],
    }
}


def add_vni(router, vrf=None):
    "A traditional VXLAN device for VNI 100 in a bridge br100 (in vrf)."
    router.cmd_raises("ip link add br100 type bridge")
    if vrf:
        router.cmd_raises("ip link set br100 master %s" % vrf)
    router.cmd_raises(
        "ip link add vxlan100 type vxlan id 100 dstport 4789 local %s nolearning"
        % LO[router.name]
    )
    router.cmd_raises("ip link set vxlan100 master br100 addrgenmode none")
    router.cmd_raises("ip link set br100 up")
    router.cmd_raises("ip link set vxlan100 up")


def build_topo(tgen):
    "r1 and r2 on s1."
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r1.cmd_raises("ip link add RED type vrf table 10")
    r1.cmd_raises("ip link set RED up")
    add_vni(r1, "RED")
    add_vni(r2)
    r1.load_frr_config(
        os.path.join(CWD, "neighbor_route_map/r1/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    r2.load_frr_config(
        os.path.join(CWD, "neighbor_route_map/r2/frr.conf"),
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


def paths_of(node):
    "The paths (dicts) of a route's JSON node, its lists of paths flattened."
    if isinstance(node, list):
        return [path for item in node for path in paths_of(item)]
    return [node] if isinstance(node, dict) else []


def rt3_meds(router, origin):
    """The MED (0: none) of each path of the RT-3 routes in router's EVPN
    table that origin's VTEP address originates, under any RD."""
    out = json.loads(router.vtysh_cmd("show bgp l2vpn evpn route type multicast json"))
    meds = []
    for entry in out.values():
        if not isinstance(entry, dict):
            continue
        for prefix, route in entry.items():
            if prefix.startswith("[") and LO[origin] in prefix:
                meds += [path.get("metric", 0) for path in paths_of(route.get("paths"))]
    return meds


def rt3_med_is(router, origin, want):
    "A check: router has origin's RT-3, each of its paths with the MED want."

    def check():
        meds = rt3_meds(router, origin)
        if meds and all(med == want for med in meds):
            return None
        return "the MEDs of %s's RT-3 at %s are %s, not %s" % (
            origin,
            router.name,
            meds,
            want,
        )

    return check


def established(r1):
    "The established transitions of r1's neighbor r2."
    out = json.loads(r1.vtysh_cmd("show bgp neighbors %s json" % R2))
    assert R2 in out, "r1 has no neighbor %s: %s" % (R2, out)
    return out[R2]["connectionsEstablished"]


def no_update_timer(r1):
    """A check right after a commit: r1's bgpd has no route-map update
    timer running, the commit applied the policy change itself."""
    out = json.loads(r1.vtysh_cmd("show bgp router json"))
    assert "bgpRmapDelayTimerRemaining" in out, "no timer in %s" % out
    assert out["bgpRmapDelayTimerRemaining"] == 0, "a route-map update waits: %s" % out


def metric_map(name, metric):
    "Route-map name: entry 10 permits all and sets the MED metric."
    entry = {
        "sequence": 10,
        "action": "permit",
        "set-action": [
            {"action": "frr-route-map:set-metric", "rmap-set-action": {"value": metric}}
        ],
    }
    return {"frr-route-map:lib": {"route-map": [{"name": name, "entry": [entry]}]}}


def evpn_neighbor(leaf, name):
    "r1's neighbor r2 with the binding leaf (naming name) in l2vpn-evpn."
    family = {"l2vpn-evpn": {leaf: name}}
    bgp = {"neighbor": [{"address": R2, "address-family": family}]}
    return {MODULE: {"l3vpn": [{"name": "default", "frr-bgp:bgp": bgp}]}}


#
# the tests
#


def test_sessions(tgen):
    "The base instance, its neighbor r2 and bd100: each has the other's RT-3."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    edit_ok(r1, "merge", BGP, BASE)
    edit_ok(r1, "replace", ROOT, with_base(SERVICES, BASE))
    expect(rt3_med_is(r2, "r1", 0), "r1's RT-3 at r2", count=90)
    expect(rt3_med_is(r1, "r2", 0), "r2's RT-3 at r1", count=90)


@pytest.mark.parametrize(
    "leaf,router,origin",
    [("import-route-map", "r1", "r2"), ("export-route-map", "r2", "r1")],
    ids=["import", "export"],
)
def test_neighbor_route_map(tgen, leaf, router, origin):
    """The map M of r1's neighbor r2 in l2vpn-evpn and M in one commit: the
    RT-3 it applies to (r2's at r1 inbound, r1's at r2 outbound) has M's
    MED; an edit of M alone changes it, the removal of the binding takes
    it away. No step resets the session or leaves a route-map timer."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, at = tgen.gears["r1"], tgen.gears[router]
    binding = BGP + "/neighbor[address='%s']/address-family/l2vpn-evpn/%s" % (R2, leaf)
    tree = metric_map("M", 50)
    tree.update(evpn_neighbor(leaf, "M"))
    before = established(r1)
    for commit, want in (
        (lambda: native_edit_ok(r1, "merge", "/", tree), 50),
        (lambda: native_edit_ok(r1, "merge", "/", metric_map("M", 70)), 70),
        (lambda: native_edit_ok(r1, "remove", binding), 0),
        (lambda: native_edit_ok(r1, "remove", RMAP + "/route-map[name='M']"), 0),
    ):
        commit()
        no_update_timer(r1)
        expect(rt3_med_is(at, origin, want), "the MED %s" % want, count=30)
    assert established(r1) == before, "the session was reset: %s, then %s" % (
        before,
        established(r1),
    )


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
