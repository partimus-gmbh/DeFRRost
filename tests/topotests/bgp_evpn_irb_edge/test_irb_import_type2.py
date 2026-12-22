#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Which MAC/IP routes of a peer the tenant of a bridge domain imports.

RFC 9135 5.2: a second label that is not zero asks for symmetric forwarding,
and only then the tenant takes a host route. RFC 9135 5.1: over VXLAN such a
route has the router MAC the frames go to. RFC 8365 6: a route that names
encapsulations and not VXLAN is not for this node. Whatever the tenant does,
the bridge domain takes the host as a remote neighbor.

Routes and checks: irb_import_common.py.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import expect, holds
from irb_receive_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module_l3vni as setup_module,
    teardown_module,
    INJ_IP,
    check_neigh,
)
from irb_import_common import (
    BROADCAST,
    GRE,
    L2VNI,
    L3VNI,
    MPLS,
    MULTICAST,
    PEER_RMAC,
    RESERVED,
    VXLAN,
    ZERO,
    check_tenant,
    host_route,
    kernel_nexthop,
    leaf2,
    mac_of,
    new_hosts,
    offer,
    prefix_of,
    zebra_rmacs,
)


def check_hosts(hosts, imported):
    "The bridge domain has the hosts, t10 has them or not."
    for number, ip in hosts:
        expect(check_neigh, leaf2(), L2VNI, ip, "remote", mac_of(number))
    for _, ip in hosts:
        expect(check_tenant, prefix_of(ip), imported, count=10)


@pytest.mark.parametrize(
    "form",
    [
        pytest.param({"encaps": ()}, id="no-encapsulation"),
        pytest.param({"encaps": (RESERVED,)}, id="reserved-tunnel-type"),
        pytest.param({"encaps": (VXLAN, MPLS)}, id="vxlan-and-mpls"),
    ],
)
def test_imported(form):
    "A route with both labels and a router MAC, for which VXLAN is not ruled out."
    hosts = new_hosts()
    offer(host_route(*host, **form) for host in hosts)
    check_hosts(hosts, True)


@pytest.mark.parametrize(
    "form",
    [
        pytest.param({"label2": None}, id="one-label"),
        pytest.param({"label2": 0}, id="second-label-zero"),
        pytest.param({"rmac": None}, id="no-router-mac"),
        pytest.param({"rmac": ZERO}, id="router-mac-zero"),
        pytest.param({"rmac": MULTICAST}, id="router-mac-multicast"),
        pytest.param({"rmac": BROADCAST}, id="router-mac-broadcast"),
        pytest.param({"encaps": (GRE,)}, id="gre-alone"),
        pytest.param({"encaps": (MPLS,)}, id="mpls-alone"),
    ],
)
def test_not_imported(form):
    "A route the tenant cannot forward by, or is not asked to."
    hosts = new_hosts()
    offer(host_route(*host, **form) for host in hosts)
    check_hosts(hosts, False)


@pytest.mark.parametrize("label2", [None, 0], ids=["none", "zero"])
def test_second_label_goes_and_comes_back(label2):
    """A peer sends the same hosts again and nothing changed but the second
    label: it goes, and comes back. t10 follows."""
    hosts = new_hosts()
    for label, imported in ((L3VNI, True), (label2, False), (L3VNI, True)):
        offer(host_route(*host, label2=label) for host in hosts)
        check_hosts(hosts, imported)


@pytest.mark.parametrize(
    "rmac", [None, ZERO, MULTICAST], ids=["none", "zero", "multicast"]
)
def test_host_without_router_mac_beside_one_with(rmac):
    """The kernel has one router MAC for a tunnel address on the L3VNI's SVI,
    and every host of that VTEP is sent to by it. A host route without a
    usable one, that comes after a good one, does not take it away."""

    def check_nexthop():
        for v6 in (False, True):
            have = [e for e in kernel_nexthop(v6) if INJ_IP in e.split()[0]]
            if len(have) != 1 or PEER_RMAC not in have[0]:
                return "the next hop %s on the SVI, IPv%d: %s, zebra has %s" % (
                    INJ_IP,
                    6 if v6 else 4,
                    have,
                    zebra_rmacs(),
                )
        return None

    good, bad = new_hosts(), new_hosts()
    routes = [host_route(*host) for host in good]
    # no marker: it would bring the good MAC once more
    offer(routes, marker=False)
    for _, ip in good:
        expect(check_tenant, prefix_of(ip), True)
    expect(check_nexthop)
    offer(routes + [host_route(*host, rmac=rmac) for host in bad], marker=False)
    for number, ip in bad:
        expect(check_neigh, leaf2(), L2VNI, ip, "remote", mac_of(number))
    # it must stay, so look for a while
    holds(check_nexthop, seconds=5)
