#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What an import reads of its next hop changes, the VPN route does not.

- The routes of pe2 have the next hop 192.168.0.77, which pe1 reaches by a
  static route over two interfaces. pe1 imports them without an LSP while one
  of the two forwards MPLS for BGP: the setting goes and comes.
- An import map writes the IGP metric into the MED: the metric changes.

inputs_lib.py has the topology.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from bgp_vpnv4_import_inputs.inputs_lib import (
    REMOTE,
    build_topo,
    converged,
    imported,
    leak,
    start,
    vpn_paths,
    vrf_paths,
    wait_for,
)
from lib import policy_model, static_model, topotest
from lib.mgmt_edit import edit_ok, vrf_xpath
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd, pytest.mark.staticd]

NEXT_HOP = "192.168.0.77"
PREFIX = "10.2.0.0/24"
INTERFACE = "/frr-bgp:bgp/all-instances/interface[name='pe1-eth0']"
LEAK = "/frr-bgp:bgp/address-family/ipv4-unicast/vpn-leaking"
NEIGHBOR = "/frr-bgp:bgp/neighbor[address='192.168.0.2']"

IGP_MAP = policy_model.route_maps(
    policy_model.route_map(
        "IGP",
        policy_model.entry(
            10, "permit", actions=[policy_model.action("set-metric", use_igp=True)]
        ),
    )
)


@pytest.fixture(scope="module")
def tgen(request):
    "The topology of inputs_lib.py, converged, pe2 with a next hop of its own."
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")
    tgen = Topogen(build_topo, request.module.__name__)
    if not tgen.hasmpls:
        pytest.skip("MPLS is not available")
    start(tgen)
    converged(tgen)
    router = tgen.gears["pe1"]
    # a second way out of the default VRF
    router.cmd_raises("ip link add second type dummy")
    router.cmd_raises("ip link set second up")
    router.cmd_raises("ip addr add 192.168.9.1/24 dev second")
    leak(tgen.gears["pe2"], "cust", "export-next-hop", NEXT_HOP)

    def told():
        paths = vpn_paths(router, REMOTE, PREFIX)
        hops = [hop.get("ip") for path in paths for hop in path.get("nexthops", [])]
        return None if hops == [NEXT_HOP] else paths

    wait_for(told, "pe1 has not the next hop of pe2's export")
    yield tgen
    tgen.stop_topology()


@pytest.fixture
def pe1(tgen):
    "The router all is about. One failed case does not skip the next."
    return tgen.gears["pe1"]


def not_valid(router, vrf, prefix):
    "None when vrf has one path of prefix and it is not valid."
    paths = vrf_paths(router, vrf, prefix)
    return None if len(paths) == 1 and not paths[0].get("valid") else paths


def forwards_mpls(router, on):
    "pe1-eth0 forwards MPLS for BGP, or not."
    edit_ok(
        router,
        "merge",
        INTERFACE,
        {"frr-bgp:interface": [{"name": "pe1-eth0", "mpls-forwarding": on}]},
    )


def reached_by(router, ways):
    "The next hop has a static route by ways, in zebra too: the lines of it."
    routes = ["ip route %s/32 %s" % (NEXT_HOP, way) for way in ways]
    static_model.lines_ok(router, routes)

    def check():
        found = static_model.rib_static(router, NEXT_HOP + "/32")
        return None if [hops for _, hops in found] == [ways] else found

    wait_for(check, "zebra has not the static route by %s" % ways)
    return routes


@pytest.mark.parametrize("ways", [["192.168.0.2"], ["192.168.0.2", "192.168.9.2"]])
def test_interface_forwards_mpls(pe1, ways):
    "The import is valid while an interface of the next hop forwards MPLS."
    routes = reached_by(pe1, ways)
    try:
        wait_for(lambda: imported(pe1, "t-plain", PREFIX), "no import at first")
        forwards_mpls(pe1, False)
        wait_for(
            lambda: not_valid(pe1, "t-plain", PREFIX),
            "valid, and no interface of the next hop forwards MPLS",
        )
        forwards_mpls(pe1, True)
        wait_for(
            lambda: imported(pe1, "t-plain", PREFIX),
            "not valid, and an interface of the next hop forwards MPLS",
        )
    finally:
        forwards_mpls(pe1, True)
        static_model.lines_ok(pe1, ["no " + route for route in routes])


def test_interface_starts_to_forward_mpls(pe1):
    "Two ways, and the routes came before the interface forwards MPLS."
    ways = ["192.168.0.2", "192.168.9.2"]
    forwards_mpls(pe1, False)
    routes = reached_by(pe1, ways)
    try:
        wait_for(
            lambda: not_valid(pe1, "t-plain", PREFIX),
            "valid, and no interface of the next hop forwards MPLS",
        )
        forwards_mpls(pe1, True)
        wait_for(
            lambda: imported(pe1, "t-plain", PREFIX),
            "not valid, and an interface of the next hop forwards MPLS",
        )
    finally:
        forwards_mpls(pe1, True)
        static_model.lines_ok(pe1, ["no " + route for route in routes])


def hop_metric(router, metric):
    "None when the import resolves its next hop with metric, else its next hops."
    paths = vrf_paths(router, "t-plain", PREFIX)
    found = [hop.get("metric") for path in paths for hop in path.get("nexthops", [])]
    return None if found == [metric] else paths


def test_import_map_writes_igp_metric(pe1):
    "The MED of an import is the metric to the next hop, also after a change."
    way = "%s/32 encap mpls 100 via 192.168.0.2 metric %d"
    neighbor = vrf_xpath("default", NEIGHBOR)
    edit_ok(pe1, "merge", policy_model.ROUTE_MAPS, IGP_MAP)
    # a next hop that need not be connected: a route of the kernel has a metric
    edit_ok(
        pe1,
        "merge",
        neighbor,
        {"frr-bgp:neighbor": [{"address": "192.168.0.2", "ebgp-multihop": 2}]},
    )
    leak(pe1, "t-plain", "import-route-map", "IGP")
    pe1.cmd_raises("ip route add " + way % (NEXT_HOP, 30))
    try:
        wait_for(lambda: hop_metric(pe1, 30), "the next hop has not the metric 30", 60)
        wait_for(
            lambda: imported(pe1, "t-plain", PREFIX, metric=30),
            "the import has not the metric to its next hop",
        )
        pe1.cmd_raises("ip route add " + way % (NEXT_HOP, 10))
        wait_for(
            lambda: imported(pe1, "t-plain", PREFIX, metric=10),
            "the import has the metric of before",
        )
        pe1.cmd_raises("ip route del " + way % (NEXT_HOP, 10))
        wait_for(
            lambda: imported(pe1, "t-plain", PREFIX, metric=30),
            "the import has the metric of before",
        )
    finally:
        edit_ok(pe1, "delete", vrf_xpath("t-plain", LEAK) + "/import-route-map")
        edit_ok(pe1, "delete", neighbor + "/ebgp-multihop")
        pe1.run("ip route flush %s/32" % NEXT_HOP)
