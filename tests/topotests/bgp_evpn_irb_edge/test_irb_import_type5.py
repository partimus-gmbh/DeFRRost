#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Which IP prefix routes of a peer the tenant of an L3VNI imports.

RFC 9136 3.2, Table 1: without a gateway IP and without an ESI the overlay
index is the router MAC, and with a label the route forwards by itself. A
route with an ESI, or with a label of zero, names an overlay index that has to
be resolved: no BGP next hop stands in for it. RFC 9136 4.4.1: over VXLAN the
route has the router MAC the frames go to. RFC 8365 6: a route that names
encapsulations and not VXLAN is not for this node. A route that names none is
one of the VPN table and never one of the tenant's own.

Routes and checks: irb_import_common.py.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import bgp_merge, edit_ok, expect, neighbor_set
from irb_receive_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module_l3vni as setup_module,
    teardown_module,
    ESI,
    INJ_IP,
)
from irb_import_common import (
    GRE,
    L3VNI,
    MPLS,
    MULTICAST,
    RESERVED,
    VXLAN,
    ZERO,
    check_tenant,
    host_route,
    leaf2,
    new_hosts,
    new_prefixes,
    offer,
    prefix_of,
    prefix_route,
)

ROUTE_MAPS = "frr-route-map:lib"
IMPORT_MAP = "address-family/l2vpn-evpn/import-route-map"


@pytest.mark.parametrize(
    "form",
    [
        pytest.param({}, id="label-and-router-mac"),
        pytest.param({"encaps": (VXLAN, MPLS)}, id="vxlan-and-mpls"),
    ],
)
def test_imported(form):
    "A route that forwards by its label and router MAC, over VXLAN."
    prefixes = new_prefixes()
    offer(prefix_route(prefix, **form) for prefix in prefixes)
    for prefix in prefixes:
        expect(check_tenant, prefix, True)


@pytest.mark.parametrize(
    "form",
    [
        pytest.param({"rmac": None}, id="no-router-mac"),
        pytest.param({"rmac": ZERO}, id="router-mac-zero"),
        pytest.param({"label": 0}, id="label-zero"),
        pytest.param({"esi": ESI[2]}, id="esi"),
        pytest.param({"encaps": (GRE,)}, id="gre-alone"),
        pytest.param({"encaps": (RESERVED,)}, id="reserved-tunnel-type"),
        pytest.param({"encaps": ()}, id="no-encapsulation"),
    ],
)
def test_not_imported(form):
    "A route the tenant cannot forward by, or one of the VPN table."
    prefixes = new_prefixes()
    offer(prefix_route(prefix, **form) for prefix in prefixes)
    for prefix in prefixes:
        expect(check_tenant, prefix, False, count=10)


def l3vni_comes_back():
    """Prefix routes without an encapsulation and a host route are there, the
    SVI of the L3VNI goes down and comes back, and the tenant asks for its
    routes again. The host route and the prefixes."""
    prefixes = new_prefixes()
    number, ip = new_hosts()[0]
    host = host_route(number, ip)
    offer([host] + [prefix_route(p, encaps=()) for p in prefixes], marker=False)
    expect(check_tenant, prefix_of(ip), True)
    for prefix in prefixes:
        assert check_tenant(prefix, False) is None

    leaf2().cmd_raises("ip link set vlan%d down" % L3VNI)
    expect(check_tenant, prefix_of(ip), False)
    leaf2().cmd_raises("ip link set vlan%d up" % L3VNI)
    expect(check_tenant, prefix_of(ip), True)
    return host, prefixes


def test_vpn_prefix_route_when_the_l3vni_comes_back():
    """A prefix route of the VPN table is not one of the tenant's own when
    the tenant asks again, as at its receipt."""
    _, prefixes = l3vni_comes_back()
    for prefix in prefixes:
        expect(check_tenant, prefix, False, count=10)


def test_vpn_prefix_route_withdrawn_after_it():
    "Whatever the tenant made of it, its withdrawal leaves nothing there."
    host, prefixes = l3vni_comes_back()
    offer([host])
    for prefix in prefixes:
        expect(check_tenant, prefix, False, count=10)


@pytest.fixture
def import_map():
    """import_map(action, leaf, value) lets the injector's IP prefix routes
    through a route-map that sets value. The other routes pass unchanged."""
    # the neighbor is there, and has no route
    offer([], marker=False)
    name = "set-at-import"

    def bind(action, leaf, value):
        kind = "frr-bgp-route-map:evpn-route-type"
        entries = [
            {
                "sequence": 10,
                "action": "permit",
                "match-condition": [
                    {"condition": kind, "rmap-match-condition": {kind: "prefix"}}
                ],
                "set-action": [
                    {
                        "action": "frr-bgp-route-map:" + action,
                        "rmap-set-action": {"frr-bgp-route-map:" + leaf: value},
                    }
                ],
            },
            {"sequence": 20, "action": "permit"},
        ]
        edit_ok(
            leaf2(),
            "merge",
            "/" + ROUTE_MAPS,
            {ROUTE_MAPS: {"route-map": [{"name": name, "entry": entries}]}},
        )
        family = {"l2vpn-evpn": {"import-route-map": name}}
        bgp_merge(
            leaf2(), {"neighbor": [{"address": INJ_IP, "address-family": family}]}
        )

    yield bind
    neighbor_set(leaf2(), INJ_IP, IMPORT_MAP, None)
    edit_ok(leaf2(), "delete", "/%s/route-map[name='%s']" % (ROUTE_MAPS, name))


def test_policy_sets_a_group_router_mac(import_map):
    """A route that comes with a group router MAC is treated as withdrawn.
    One that gets it from the inbound policy is no route of the tenant
    either."""
    import_map("set-extcommunity-evpn-rmac", "extcommunity-evpn-rmac", MULTICAST)
    prefixes = new_prefixes()
    offer(prefix_route(prefix) for prefix in prefixes)
    for prefix in prefixes:
        expect(check_tenant, prefix, False, count=10)


@pytest.mark.parametrize("family", [4, 6], ids=["ipv4", "ipv6"])
def test_policy_sets_a_gateway_of_zero(import_map, family):
    "A gateway IP of zero is none, and nothing resolves it: no route."
    v6 = family == 6
    gateway = "evpn-gateway-ip-ipv%d" % family
    import_map("set-" + gateway, gateway, "::" if v6 else "0.0.0.0")
    prefix = new_prefixes()[v6]
    offer([prefix_route(prefix)])
    expect(check_tenant, prefix, False, count=10)


def test_group_router_mac_is_withdrawn():
    "RFC 9136 3.2: a route with a group router MAC is treated as withdrawn."
    prefixes = new_prefixes()
    offer(prefix_route(prefix) for prefix in prefixes)
    for prefix in prefixes:
        expect(check_tenant, prefix, True)
    offer(
        [prefix_route(prefix, rmac=MULTICAST) for prefix in prefixes],
        refused=len(prefixes),
    )
    for prefix in prefixes:
        expect(check_tenant, prefix, False)
