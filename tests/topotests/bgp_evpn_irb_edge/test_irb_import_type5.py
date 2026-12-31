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
from irb_edge_common import expect
from irb_receive_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module_l3vni as setup_module,
    teardown_module,
    ESI,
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
    import_map,
    leaf2,
    new_hosts,
    new_prefixes,
    offer,
    prefix_of,
    prefix_route,
    soon,
)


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
        soon(check_tenant, prefix, False)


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
        soon(check_tenant, prefix, False)


def test_vpn_prefix_route_withdrawn_after_it():
    "Whatever the tenant made of it, its withdrawal leaves nothing there."
    host, prefixes = l3vni_comes_back()
    offer([host])
    for prefix in prefixes:
        soon(check_tenant, prefix, False)


def test_policy_sets_a_group_router_mac(import_map):
    """A route that comes with a group router MAC is treated as withdrawn.
    An inbound policy that would give one to a route is refused, and the
    routes stay as they are."""
    prefixes = new_prefixes()
    offer(prefix_route(prefix) for prefix in prefixes)
    for prefix in prefixes:
        expect(check_tenant, prefix, True)
    refused = "The router MAC is a unicast address."
    import_map("ip-prefix", {"evpn": {"router-mac": MULTICAST}}, refused)
    for prefix in prefixes:
        soon(check_tenant, prefix, True)


@pytest.mark.parametrize("family", [4, 6], ids=["ipv4", "ipv6"])
def test_policy_sets_a_gateway_of_zero(import_map, family):
    "A gateway IP of zero is none: a policy that would set it is refused."
    v6 = family == 6
    prefix = new_prefixes()[v6]
    offer([prefix_route(prefix)])
    expect(check_tenant, prefix, True)
    refused = "A gateway IP is a unicast address that is not link-local."
    import_map(
        "ip-prefix", {"evpn": {"gateway-ip": "::" if v6 else "0.0.0.0"}}, refused
    )
    soon(check_tenant, prefix, True)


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
