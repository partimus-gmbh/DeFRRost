#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The automatic RDs of a model bgpd (r1: zebra, mgmtd, bgpd --model) whose
base instance writes no router-id: they take the router ID zebra gives
bgpd, 10.0.0.1 (r1's loopback). A configured ipv4 RD that is an automatic
RD of that router ID is refused at the commit by bgpd, which knows it,
with the running configuration and the routes as before. With a router-id
written in the tree the automatic RDs take that one, and the same RD is
another RD.

r1 has the VRFs RED (L3VNI 4001, the subnet 10.10.1.0/24 on red1) and BLUE
(L3VNI 4002, 10.10.2.0/24 on blue1). r2 is a classic VTEP with both L3VNIs,
the observer.

The tests run in order and each starts from the state the one before left.
"""

import json
import os

import pytest
from lib import topotest
from lib.mgmt_edit import edit_ok, edit_refused
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
BGP = "/frr-bgp:bgp"
LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
RED_NET = "10.10.1.0"
BLUE_NET = "10.10.2.0"
# the text of bgp_model_evpn_zebra_router_id_rules() for BLUE's RD
TAKEN = (
    "rd ipv4 10.0.0.1:4001 of the IP-VRF of l3vpn BLUE is the automatic RD of the"
    " IP-VRF of l3vpn RED: the base instance's router-id and the index make"
    " this RD: write another RD or index"
)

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

# the tenant's BGP: its connected subnets as routes of the VRF
REDISTRIBUTE = {
    "address-family": {"ipv4-unicast": {"redistribute": [{"protocol": "connected"}]}}
}


def tenant(name, l3vni, rd=None):
    "The l3vpn name on the VRF name: its IP-VRF in dc advertising, with rd."
    ipvrf = {"l3vni": l3vni, "ip-prefix-routes": {"ipv4": {"advertise": "enable"}}}
    if rd:
        ipvrf["rd"] = rd
    return {
        "name": name,
        "domain": [{"name": "dc", "evpn": ipvrf}],
        "frr-bgp:bgp": REDISTRIBUTE,
    }


def ipv4_rd(address, number):
    return {"ipv4": {"administrator": address, "assigned-number": number}}


def services(blue_rd=None):
    "The domain dc, RED with its automatic RD and BLUE with blue_rd."
    return {
        MODULE: {
            "domain": [{"name": "dc", "transport": ["vxlan"]}],
            "l3vpn": [tenant("RED", 4001), tenant("BLUE", 4002, blue_rd)],
        }
    }


def add_vrf(router, vrf, table):
    router.cmd_raises("ip link add %s type vrf table %d" % (vrf, table))
    router.cmd_raises("ip link set %s up" % vrf)


def add_l3vni(router, vni, vrf):
    "The L3VNI vni of vrf: VXLAN device vxlan<vni> in the bridge br<vni>, the SVI."
    router.cmd_raises("ip link add br%d type bridge" % vni)
    router.cmd_raises("ip link set br%d master %s" % (vni, vrf))
    router.cmd_raises(
        "ip link add vxlan%d type vxlan id %d dstport 4789 local %s nolearning"
        % (vni, vni, LO[router.name])
    )
    router.cmd_raises("ip link set vxlan%d master br%d addrgenmode none" % (vni, vni))
    router.cmd_raises("ip link set br%d up" % vni)
    router.cmd_raises("ip link set vxlan%d up" % vni)


def add_subnet(router, name, vrf, address):
    "A dummy device name in vrf with address: a connected subnet of the VRF."
    router.cmd_raises("ip link add %s type dummy" % name)
    router.cmd_raises("ip link set %s master %s" % (name, vrf))
    router.cmd_raises("ip addr add %s dev %s" % (address, name))
    router.cmd_raises("ip link set %s up" % name)


def build_topo(tgen):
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
    for name in ("r1", "r2"):
        router = tgen.gears[name]
        add_vrf(router, "RED", 10)
        add_vrf(router, "BLUE", 20)
        add_l3vni(router, 4001, "RED")
        add_l3vni(router, 4002, "BLUE")
    r1 = tgen.gears["r1"]
    add_subnet(r1, "red1", "RED", "10.10.1.1/24")
    add_subnet(r1, "blue1", "BLUE", "10.10.2.1/24")
    r1.load_frr_config(
        os.path.join(CWD, "ipvrf_zebra_router_id/r1/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    tgen.gears["r2"].load_frr_config(
        os.path.join(CWD, "ipvrf_zebra_router_id/r2/frr.conf")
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


def vtysh_json(router, cmd):
    """The JSON object of cmd at router; None where the reply is no JSON
    object: no answer is no empty table, a check that reads None fails."""
    try:
        out = json.loads(router.vtysh_cmd(cmd))
    except ValueError:
        return None
    return out if isinstance(out, dict) else None


def rt5_rds(tgen, net):
    """The RDs under which r2's EVPN table has r1's RT-5 of net, sorted; None
    where r2's bgpd did not answer (its answer counts its prefixes,
    numPrefix)."""
    out = vtysh_json(tgen.gears["r2"], "show bgp l2vpn evpn route type prefix json")
    if out is None or "numPrefix" not in out:
        return None
    key = "[5]:[0]:[24]:[%s]" % net
    return sorted(
        rd
        for rd, entry in out.items()
        if isinstance(entry, dict)
        and not rd.startswith(LO["r2"] + ":")
        and key in entry
    )


def routes_are(tgen, red, blue):
    "A check: RED's subnet is at r2 under exactly red, BLUE's under blue."

    def check():
        got = (rt5_rds(tgen, RED_NET), rt5_rds(tgen, BLUE_NET))
        want = (sorted(red), sorted(blue))
        return None if got == want else "RED's and BLUE's RDs at r2: %s" % (got,)

    return check


def check_session(tgen):
    out = vtysh_json(tgen.gears["r2"], "show bgp neighbors 192.168.1.1 json") or {}
    state = out.get("192.168.1.1", {}).get("bgpState")
    return None if state == "Established" else "r2 to r1: %s" % state


def backend(r1):
    def check():
        out = r1.vtysh_cmd("show mgmt backend-adapter all")
        return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out

    return check


#
# the tests
#


def test_automatic_rds_of_zebras_router_id(tgen):
    "No router-id in the tree: RED and BLUE under 10.0.0.1:<L3VNI> at r2."
    r1 = tgen.gears["r1"]
    expect(backend(r1), "bgpd is no backend")
    edit_ok(r1, "merge", BGP, BASE)
    edit_ok(r1, "replace", ROOT, services())
    expect(lambda: check_session(tgen), "no session", count=90)
    expect(
        routes_are(tgen, ["10.0.0.1:4001"], ["10.0.0.1:4002"]), "the subnets", count=90
    )


def test_rd_of_an_automatic_rd_refused(tgen):
    """BLUE's RD 10.0.0.1:4001, RED's automatic RD with zebra's router ID:
    refused, the routes at r2 as before."""
    r1 = tgen.gears["r1"]

    def unchanged():
        expect(
            routes_are(tgen, ["10.0.0.1:4001"], ["10.0.0.1:4002"]),
            "the subnets after the refused commit",
        )

    edit_refused(
        r1,
        "replace",
        ROOT,
        services(ipv4_rd("10.0.0.1", 4001)),
        TAKEN,
        ROOT,
        unchanged,
    )
    # another RD of zebra's router ID is no automatic RD
    edit_ok(r1, "replace", ROOT, services(ipv4_rd("10.0.0.1", 4042)))
    expect(routes_are(tgen, ["10.0.0.1:4001"], ["10.0.0.1:4042"]), "BLUE's own RD")


def test_router_id_of_the_tree_rules(tgen):
    """The router-id 10.0.0.5 in the tree: RED's automatic RD is
    10.0.0.5:4001, so BLUE's RD 10.0.0.1:4001 is accepted; the router-id
    removed again with BLUE's RD in one commit."""
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", BGP, {"frr-bgp:bgp": {"router-id": "10.0.0.5"}})
    edit_ok(r1, "replace", ROOT, services(ipv4_rd("10.0.0.1", 4001)))
    expect(
        routes_are(tgen, ["10.0.0.5:4001"], ["10.0.0.1:4001"]),
        "RED under the tree's router ID, BLUE under its RD",
    )
    edit_ok(r1, "replace", ROOT, services())
    edit_ok(r1, "remove", BGP + "/router-id")
    expect(
        routes_are(tgen, ["10.0.0.1:4001"], ["10.0.0.1:4002"]),
        "zebra's router ID again",
    )


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
