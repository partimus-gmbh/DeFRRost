#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The base instance imports from the VPN what the tree says, and nothing
else, in its BGP table and in zebra's default table.

Topology leak/ (as test_bgp_model_vpn_leaking.py): r1 runs bgpd --model,
base AS 65001, with r2 (classic PE, AS 65002, eBGP) as its VPN neighbor on
r1-eth0, mpls-forwarding on r1-eth0. r2 originates 10.2.2.0/24 (route
target 65001:100), 10.2.4.0/24 (65001:200) and 10.2.9.0/24 (65001:999).

Why not ibgp_pe/: there r2 is an iBGP peer (its next hop must reach r2 as r1
announces it), and a route imported from an iBGP VPN peer is
valid only over a labelled path to its next hop (LDP), which the topology
has not (bgp_isvalid_nexthop_for_mpls()): the base took the route into its
table, never into zebra. An eBGP peer on a connected next hop with
mpls-forwarding on the interface makes the import valid
(bgp_isvalid_nexthop_for_ebgp()).

The base imports 65001:100, then 65001:200 instead; r2 withdraws
10.2.4.0/24 and sends it again: gone and back; the leaking of the base
removed: gone, and r2 sending it again brings nothing.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import config_loads_ok, edits_ok
from lib.topogen import Topogen
from tenant_lib import BGP, TOP, backend, established, wait_for
from tenant_neighbor_lib import has_route, in_rib

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

TOPOLOGY = "leak"
MODULE = "frr-bgp:bgp"
R1 = "10.0.12.1"
R2 = "10.0.12.2"
R2_RED = ("65002:1", "10.2.2.0/24")
R2_BLUE = ("65002:2", "10.2.4.0/24")

INSTANCE = {
    "autonomous-system": 65001,
    "router-id": R1,
    "ebgp-requires-policy": False,
    "neighbor-defaults": {"timers": {"connect-retry": 1}},
    "neighbor": [
        {
            "address": R2,
            "remote-as": 65002,
            "address-family": {
                "ipv4-unicast": {"admin-state": "disable"},
                "ipv4-vpn": {"admin-state": "enable"},
                "ipv6-vpn": {"admin-state": "enable"},
            },
        }
    ],
}
# the import from the eBGP peer is valid with it (see above)
ALL_INSTANCES = {"interface": [{"name": "r1-eth0", "mpls-forwarding": True}]}


def rts(*numbers):
    return {"as2": [{"global-admin": 65001, "local-admin": n} for n in numbers]}


def base_replace(r1, vpn=None):
    """The base instance whole: INSTANCE, with the vpn-leaking vpn of IPv4
    unicast, and ALL_INSTANCES in the same commit."""
    data = dict(INSTANCE)
    if vpn:
        data["address-family"] = {"ipv4-unicast": {"vpn-leaking": vpn}}
    edits_ok(
        r1,
        [
            ("replace", BGP, {MODULE: data}),
            ("replace", TOP, {MODULE: {"all-instances": ALL_INSTANCES}}),
        ],
    )


@pytest.fixture(scope="module")
def tgen(request):
    "As test_bgp_model_vpn_leaking.py, from leak/; the VRFs of r1 are not needed."
    tgen = Topogen(
        {"s1": ("r1", "r2"), "s2": ("r1", "r3"), "s3": ("r1", "r4")},
        request.module.__name__,
    )
    tgen.start_topology()
    for name, router in tgen.routers().items():
        conf = os.path.join(CWD, TOPOLOGY, name, "frr.conf")
        if name == "r1":
            router.load_frr_config(conf, extra_daemons=[("bgpd", "--model")])
        else:
            router.load_frr_config(conf, extra_daemons=["bgpd"])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def routers(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears["r1"], tgen.gears["r2"]


def vpn_paths(router, rd_text, prefix):
    "The paths of prefix under rd_text in router's VPN table."
    out = json.loads(
        router.vtysh_cmd("show bgp ipv4 vpn rd %s %s json" % (rd_text, prefix)) or "{}"
    )
    return out.get(rd_text, {}).get("paths", [])


def all_of(*checks):
    def check():
        for one in checks:
            result = one()
            if result:
                return result
        return None

    return check


def base_has(r1, prefix, present=True):
    "A check: the base's BGP table and zebra's default table have prefix, or not."
    return all_of(
        has_route(r1, prefix, present),
        in_rib(r1, prefix, "default", present),
    )


def r2_network(r2, prefix, rd_text, label, rmap, present):
    """r2's VPN network prefix: configured, or removed (a withdrawal at r1).
    The `no` form takes no route-map (bgp_mplsvpn.c); r2 must accept it."""
    line = "network %s rd %s label %d" % (prefix, rd_text, label)
    line = line + " route-map %s" % rmap if present else "no " + line
    out = r2.vtysh_cmd(
        "\n".join(
            ["configure terminal", "router bgp 65002", "address-family ipv4 vpn", line]
        )
    )
    assert "% " not in out, "r2 refused %r: %s" % (line, out)


def test_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for router in tgen.routers().values():
        config_loads_ok(router)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_session(tgen):
    r1, r2 = routers(tgen)
    base_replace(r1)
    wait_for(established(r2, R1), "r2 never reached r1", count=90)
    wait_for(lambda: None if vpn_paths(r1, *R2_RED) else "r1 lacks it", "r2's route")


def test_import(tgen):
    """The base imports 65001:100, then 65001:200 instead, a
    withdrawal of r2 and its route again, the leaking of the base removed,
    r2's route again: the base and zebra's default table have what the tree
    imports and nothing else, each time."""
    r1, r2 = routers(tgen)
    base_replace(r1, {"import-from-vpn": True, "import-route-target": rts(100)})
    wait_for(base_has(r1, R2_RED[1]), "the base imports 65001:100")

    base_replace(r1, {"import-from-vpn": True, "import-route-target": rts(200)})
    wait_for(base_has(r1, R2_BLUE[1]), "the base imports 65001:200")
    wait_for(base_has(r1, R2_RED[1], False), "the base kept 65001:100's route")

    r2_network(r2, R2_BLUE[1], R2_BLUE[0], 2224, "rt-blue", False)
    wait_for(base_has(r1, R2_BLUE[1], False), "r2's withdrawal left in the base")
    r2_network(r2, R2_BLUE[1], R2_BLUE[0], 2224, "rt-blue", True)
    wait_for(base_has(r1, R2_BLUE[1]), "r2's route again in the base")

    base_replace(r1)
    wait_for(base_has(r1, R2_BLUE[1], False), "the leaking of the base removed")
    r2_network(r2, R2_BLUE[1], R2_BLUE[0], 2224, "rt-blue", False)
    wait_for(
        lambda: None if not vpn_paths(r1, *R2_BLUE) else "r1 holds r2's route",
        "r2's withdrawal at r1",
    )
    r2_network(r2, R2_BLUE[1], R2_BLUE[0], 2224, "rt-blue", True)
    wait_for(lambda: None if vpn_paths(r1, *R2_BLUE) else "r1 lacks it", "r2 again")
    assert base_has(r1, R2_BLUE[1], False)() is None, "the base took it again"
    assert base_has(r1, R2_RED[1], False)() is None, "the base has 65001:100's route"


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
