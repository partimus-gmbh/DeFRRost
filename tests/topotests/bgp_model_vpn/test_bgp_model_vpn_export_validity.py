#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A route of a tenant has a VPN export copy only while its next hop is valid,
and the copy follows the IGP metric of that next hop where the export
route-map reads it.

Topology ibgp_pe/: r1 runs bgpd --model, base AS 65001 with r2 (PE, AS
65001, iBGP) as its VPN neighbor on r1-eth0. The tenant RED (VRF red,
table 10, r1-eth1) has r3 (AS 65003) as its eBGP neighbor (ebgp-multihop
2), its own network 10.15.8.0/24, and exports under 65001:1 with the route
target 65001:101 and the label 101 through a route-map that sets the MED
to the IGP metric. r3 announces 10.15.9.0/24 with the next hop
198.51.100.9, set by its outbound route-map.

- No route of RED's VRF to 198.51.100.9: r1 holds the route, not valid,
  and has no VPN copy of it.
- RED's export route target becomes 65001:102, all of RED's routes are
  exported again: still no copy of the route.
- A kernel route to 198.51.100.9 of metric 30: r2 has the route, MED 30.
- A second kernel route to it over the same gateway, of metric 10, which
  zebra prefers: the next hop stays resolved, only its metric changes. r2
  has the route with MED 10.
- Both kernel routes gone: r1 has no VPN copy of the route.

After every step the record of copies of r1 and r2 has no error
(lib/bgp_copies.py).
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import bgp_copies
from lib.mgmt_edit import (
    config_loads_ok,
    edits_ok,
    native_edit_ok,
    type_edits,
    typed_on,
)
from lib.topogen import Topogen
from tenant_lib import (
    BGP,
    announce_next_hop,
    backend,
    established,
    keeping_default,
    tenant_path,
    wait_for,
    ORIGINS,
    origin_vrfs,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

TOPOLOGY = "ibgp_pe"
MODULE = "frr-bgp:bgp"
R1 = "10.0.12.1"
R1_RED = "10.0.3.1"
R2 = "10.0.12.2"
R3 = "10.0.3.3"
RED_RD = "65001:1"
RED_TABLE = 10
ROUTE = "10.15.9.0/24"
RED_NETWORK = "10.15.8.0/24"
NEXTHOP = "198.51.100.9"

INSTANCE = {
    "autonomous-system": 65001,
    "router-id": R1,
    "ebgp-requires-policy": False,
    "neighbor-defaults": {"timers": {"connect-retry": 1}},
    "neighbor": [
        {
            "address": R2,
            "remote-as": 65001,
            "address-family": {
                "ipv4-unicast": {"admin-state": "disable"},
                "ipv4-vpn": {"admin-state": "enable"},
            },
        }
    ],
}


def export_rt(number):
    "The export route target 65001:number of RED."
    return {"as2": [{"global-admin": 65001, "local-admin": number}]}


EXPORT = {
    "export-to-vpn": True,
    "export-route-distinguisher": {
        "as2": {"administrator": 65001, "assigned-number": 1}
    },
    "export-route-target": export_rt(101),
    "export-label": 101,
    "export-route-map": "IGP",
}

RED = {
    "frr-vrf:vrf": [
        {
            "name": "RED",
            "linux-vrf": "red",
            MODULE: {
                "router-id": R1_RED,
                "ebgp-requires-policy": False,
                "network-requires-rib-route": False,
                "neighbor-defaults": {"timers": {"connect-retry": 1}},
                "neighbor": [{"address": R3, "remote-as": 65003, "ebgp-multihop": 2}],
                "address-family": {
                    "ipv4-unicast": {
                        "vpn-leaking": EXPORT,
                        "network": [{"prefix": RED_NETWORK}],
                    }
                },
            },
        }
    ]
}

# the export route-map of RED: the MED of a copy is its source's IGP metric
IGP_MAP = {
    "frr-route-map:lib": {
        "route-map": [
            {
                "name": "IGP",
                "entry": [
                    {
                        "sequence": 10,
                        "action": "permit",
                        "set-action": [
                            {
                                "action": "frr-route-map:set-metric",
                                "rmap-set-action": {"use-igp": True},
                            }
                        ],
                    }
                ],
            }
        ]
    }
}


@pytest.fixture(scope="module")
def tgen(request):
    "As test_bgp_model_vpn_export_labels.py, from ibgp_pe/."
    tgen = Topogen(
        {"s1": ("r1", "r2"), "s2": ("r1", "r3"), "s3": ("r1", "r4")},
        request.module.__name__,
    )
    tgen.start_topology()
    origin_vrfs(tgen.gears["r2"], *ORIGINS)
    for name, router in tgen.routers().items():
        conf = os.path.join(CWD, TOPOLOGY, name, "frr.conf")
        router.load_frr_config(conf, extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add red type vrf table %d" % RED_TABLE)
    r1.cmd_raises("ip link set red up")
    r1.cmd_raises("ip link set r1-eth1 master red")
    r1.cmd_raises("ip link set r1-eth1 up")
    r1.cmd_raises("ip addr replace %s/24 dev r1-eth1" % R1_RED)
    yield tgen
    tgen.stop_topology()


def routers(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]


def kernel_route(r1, op, metric):
    "The kernel route to the next hop in RED's table, of metric: added or deleted (op)."
    r1.cmd_raises(
        "ip route %s %s/32 via %s table %d metric %d"
        % (op, NEXTHOP, R3, RED_TABLE, metric)
    )


def red_path_is(r1, valid):
    "A check: r1 holds r3's route in RED, valid or not."

    def check():
        out = r1.vtysh_json("show bgp vrf red ipv4 unicast %s json" % ROUTE) or {}
        got = [
            bool(path.get("valid"))
            for path in out.get("paths", [])
            if path.get("peer", {}).get("peerId") == R3
        ]
        if got == [valid]:
            return None
        return "r1's paths of %s in RED are valid: %s, not [%s]" % (ROUTE, got, valid)

    return check


def vpn_paths(router, prefix):
    "The paths of prefix under RED's RD in router's VPN table ([] none, None no answer)."
    out = router.vtysh_json("show bgp ipv4 vpn rd %s %s json" % (RED_RD, prefix))
    if out is None:
        return None
    return out.get(RED_RD, {}).get("paths", [])


def no_copy(router):
    "A check: router's VPN table has no path of r3's route under RED's RD."

    def check():
        paths = vpn_paths(router, ROUTE)
        if paths == []:
            return None
        return "%s has the paths %s of %s" % (router.name, paths, ROUTE)

    return check


def copy_of_med(router, med):
    "A check: router's VPN table has one path of r3's route under RED's RD, of MED med."

    def check():
        paths = vpn_paths(router, ROUTE)
        got = None if paths is None else [path.get("metric", 0) for path in paths]
        if got == [med]:
            return None
        return "%s has %s with the MEDs %s, not [%d]" % (router.name, ROUTE, got, med)

    return check


def red_network_exported(r1, target):
    "A check: r1's VPN copy of RED's own network carries the route target alone."

    def check():
        paths = vpn_paths(r1, RED_NETWORK) or []
        got = [path.get("extendedCommunity", {}).get("string") for path in paths]
        if got == ["RT:%s" % target]:
            return None
        return "r1's copies of %s have the route targets %s, not %s" % (
            RED_NETWORK,
            got,
            target,
        )

    return check


def test_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for router in tgen.routers().values():
        config_loads_ok(router)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_route_of_an_unresolved_next_hop(tgen):
    "RED exports its network, r1 holds r3's route, not valid."
    r1, r2, r3 = routers(tgen)
    native_edit_ok(r1, "merge", "/", typed_on(r1, IGP_MAP))
    edits_ok(
        r1,
        [("replace", BGP, {MODULE: INSTANCE})]
        + type_edits("default", {MODULE: INSTANCE}),
    )
    edits_ok(r1, keeping_default(r1, RED))
    announce_next_hop(r3, R1_RED, NEXTHOP)
    family = {"ipv4-unicast": {"network": [{"prefix": ROUTE}]}}
    edits_ok(r3, [("merge", BGP, {MODULE: {"address-family": family}})])
    wait_for(established(r2, R1), "r2 never reached r1", count=90)
    wait_for(red_network_exported(r1, "65001:101"), "the copy of RED's network at r1")
    wait_for(red_path_is(r1, False), "r3's route at r1", count=90)


def test_no_copy_without_a_valid_next_hop(tgen):
    "The route received with an unresolved next hop has no copy."
    r1, r2, _ = routers(tgen)
    wait_for(red_path_is(r1, False), "r3's route at r1")
    wait_for(no_copy(r1), "the copy of a route not valid at r1", count=10)
    wait_for(no_copy(r2), "the route not valid at r2")
    bgp_copies.check("the route not valid")


def test_no_copy_after_all_routes_exported_again(tgen):
    "A new export route target exports RED's routes again, r3's still has no copy."
    r1, _, _ = routers(tgen)
    leaking = {"vpn-leaking": {"export-route-target": export_rt(102)}}
    path = tenant_path("RED") + "/address-family/ipv4-unicast/vpn-leaking"
    edits_ok(
        r1,
        [
            ("remove", path + "/export-route-target", None),
            (
                "merge",
                tenant_path("RED"),
                {MODULE: {"address-family": {"ipv4-unicast": leaking}}},
            ),
        ],
    )
    wait_for(red_network_exported(r1, "65001:102"), "RED's network exported again")
    wait_for(red_path_is(r1, False), "r3's route at r1")
    wait_for(no_copy(r1), "the copy of a route not valid at r1", count=10)
    bgp_copies.check("RED's routes exported again")


def test_copy_of_the_metric_of_the_next_hop(tgen):
    "The next hop resolves: r2 has the route with the metric as its MED."
    r1, r2, _ = routers(tgen)
    kernel_route(r1, "add", 30)
    wait_for(red_path_is(r1, True), "r3's route valid at r1")
    wait_for(copy_of_med(r2, 30), "the route of the metric 30 at r2")
    bgp_copies.check("the next hop resolved")


def test_copy_follows_the_metric_alone(tgen):
    "The next hop's metric changes and nothing else: r2 has the new MED."
    r1, r2, _ = routers(tgen)
    kernel_route(r1, "add", 10)
    wait_for(copy_of_med(r2, 10), "the route of the metric 10 at r2", count=20)
    bgp_copies.check("the metric changed")


def test_no_copy_after_the_next_hop_is_lost(tgen):
    "The next hop does not resolve anymore: the copy goes."
    r1, r2, _ = routers(tgen)
    kernel_route(r1, "del", 10)
    kernel_route(r1, "del", 30)
    wait_for(red_path_is(r1, False), "r3's route not valid at r1")
    wait_for(no_copy(r1), "the copy of a route not valid at r1")
    wait_for(no_copy(r2), "the route not valid at r2")
    bgp_copies.check("the next hop lost")


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
