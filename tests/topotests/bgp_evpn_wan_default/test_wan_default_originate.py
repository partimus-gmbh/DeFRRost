#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What a default route is advertised with as gateway IP, by the way it comes into the
tenant and by the policy that names the gateway. See wan_default_common.py for the
topology, fw1 is FRR as the firewall. No packets here.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import policy_model, topotest
from lib.mgmt_edit import edits_ok, vrf_xpath
from lib.topogen import get_topogen

from wan_default_common import (
    FAMILIES,
    FIREWALLS,
    FLOATING,
    VTEP,
    default_routes,
    firewall_vtep,
    start,
    stop,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

PREFIX_ROUTES = "/frr-services:l3vpn/domain[name='dc']/evpn/ip-prefix-routes/"
STATIC = vrf_xpath("T10", "/frr-static:static-routes")
OUT = vrf_xpath(
    "default",
    "/frr-bgp:bgp/neighbor[address='10.10.10.3']/address-family/l2vpn-evpn",
)


def setup_module(mod):
    "Sets up the pytest environment"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, FIREWALLS, firewall_vtep)


def teardown_module(_mod):
    "Teardown the pytest environment"
    stop()


def _expect_gateways(wanted):
    "fw1's default routes have the gateway IPs of wanted {family: address}."
    spine = get_topogen().gears["spine"]
    ok, got = topotest.run_and_expect(
        lambda: {
            family: routes.get(VTEP["fw1"], ("no route",))[0]
            for family, routes in default_routes(spine).items()
        },
        wanted,
        count=30,
        wait=1,
    )
    assert ok, "the gateway IPs of fw1's default routes are %s, not %s" % (got, wanted)


def _families(leaf, value):
    "The edits that give leaf value in both families, %s in it is 4 or 6."
    return [
        (
            "merge",
            vrf_xpath("T10", PREFIX_ROUTES + family + "/" + leaf),
            {"frr-services:" + leaf: value.replace("%s", family[-1])},
        )
        for family in FAMILIES
    ]


def _static_default(present):
    "The edit for fw1's own default routes, to the router in the WAN."
    if not present:
        return ("remove", STATIC, None)
    routes = [
        {"prefix": net, "gateway": [{"address": router}]}
        for net, router in (("0.0.0.0/0", "203.0.113.1"), ("::/0", "2001:db8:113::1"))
    ]
    return (
        "merge",
        STATIC,
        {"frr-static:static-routes": {"route": routes}},
    )


@pytest.fixture(name="source")
def fixture_source(request):
    """fw1 has its default routes from request.param: "static", as in its frr.conf, or
    "originated", originate-default-route without a default route in the tenant."""
    fw1 = get_topogen().gears["fw1"]
    leaf = "originate-default-route"
    if request.param == "originated":
        edits_ok(fw1, [_static_default(False)] + _families(leaf, "enable"))
    yield fw1
    if request.param == "originated":
        edits_ok(fw1, [_static_default(True)] + _families(leaf, "disable"))


@pytest.fixture(name="clause")
def fixture_clause(source, request):
    """What the export policy of the tenant sets: "gateway-ip", as in frr.conf and
    here without gateway-ip enable, or "next-hop", which gateway-ip enable makes the
    gateway IP of the route."""
    if request.param == "next-hop":
        maps = [
            policy_model.route_map(
                "HOP" + family[-1],
                policy_model.entry(10, "permit", actions=[_set_next_hop(family)]),
            )
            for family in FAMILIES
        ]
        edits = [("merge", policy_model.ROUTE_MAPS, policy_model.route_maps(*maps))]
        edits_ok(source, edits + _families("export-route-map", "HOP%s"))
    else:
        edits_ok(source, _families("gateway-ip", "disable"))
    yield request.param
    if request.param == "next-hop":
        edits_ok(source, _families("export-route-map", "WAN%s"))
    else:
        edits_ok(source, _families("gateway-ip", "enable"))


def _set_next_hop(family):
    "The clause that sets the floating address as next hop."
    name = "ipv4-next-hop" if family == "ipv4" else "ipv6-nexthop-global"
    return policy_model.action(name, FLOATING[family])


def _set_gateway(family):
    "The clause that sets the floating address as gateway IP."
    return policy_model.action("set-evpn-gateway-ip-" + family, FLOATING[family])


@pytest.mark.parametrize("clause", ["next-hop", "gateway-ip"], indirect=True)
@pytest.mark.parametrize("source", ["static", "originated"], indirect=True)
def test_export_policy_names_the_gateway(source, clause):
    """The export policy of the tenant decides the gateway IP of a default route,
    wherever the route comes from."""
    _expect_gateways(FLOATING)


@pytest.fixture(name="neighbor_policy")
def fixture_neighbor_policy(source):
    "The policy towards the spine sets the gateway of a default route."
    actions = [_set_gateway(family) for family in FAMILIES]
    default = policy_model.match("evpn-default-route", [None])
    policy = policy_model.route_map(
        "FLOATING",
        policy_model.entry(10, "permit", matches=[default], actions=actions),
        policy_model.entry(20, "permit"),
    )
    edits_ok(
        source,
        [
            ("merge", policy_model.ROUTE_MAPS, policy_model.route_maps(policy)),
            (
                "merge",
                OUT + "/export-route-map",
                {"frr-bgp:export-route-map": "FLOATING"},
            ),
        ],
    )
    yield
    edits_ok(source, [("remove", OUT + "/export-route-map", None)])


@pytest.mark.parametrize("source", ["originated"], indirect=True)
def test_neighbor_policy_names_the_gateway(neighbor_policy):
    "The policy towards a neighbor names it."
    _expect_gateways(FLOATING)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
