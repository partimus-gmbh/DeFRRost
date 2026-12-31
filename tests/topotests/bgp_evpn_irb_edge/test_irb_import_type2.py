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
    check_neigh,
)
from irb_import_common import (
    BROADCAST,
    GRE,
    L2VNI,
    L3VNI,
    MPLS,
    MULTICAST,
    OTHER_RMAC,
    PEER_RMAC,
    RESERVED,
    VXLAN,
    ZERO,
    check_peer_rmac,
    check_tenant,
    host_route,
    import_map,
    leaf2,
    mac_of,
    new_hosts,
    offer,
    prefix_of,
    soon,
)


def check_hosts(hosts, imported):
    "The bridge domain has the hosts, t10 has them or not."
    for number, ip in hosts:
        expect(check_neigh, leaf2(), L2VNI, ip, "remote", mac_of(number))
    for _, ip in hosts:
        soon(check_tenant, prefix_of(ip), imported)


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

    good, bad = new_hosts(), new_hosts()
    routes = [host_route(*host) for host in good]
    # no marker: it would bring the good MAC once more
    offer(routes, marker=False)
    for _, ip in good:
        expect(check_tenant, prefix_of(ip), True)
    expect(check_peer_rmac, PEER_RMAC)
    offer(routes + [host_route(*host, rmac=rmac) for host in bad], marker=False)
    for number, ip in bad:
        expect(check_neigh, leaf2(), L2VNI, ip, "remote", mac_of(number))
    # it must stay, so look for a while
    holds(check_peer_rmac, PEER_RMAC, seconds=5)


def test_policy_takes_the_router_mac(import_map):
    """The inbound policy removes the communities of the hosts' routes and
    gives them their route targets again: they have no router MAC."""
    targets = [{"global-admin": 65000, "local-admin": vni} for vni in (L2VNI, L3VNI)]
    import_map(
        "mac-ip", {"extended-community": {"set": {"route-target": {"as2": targets}}}}
    )
    hosts = new_hosts()
    offer((host_route(*host) for host in hosts), marker=False)
    check_hosts(hosts, False)


def test_policy_sets_the_router_mac(import_map):
    "A route without a router MAC gets one from the inbound policy."
    import_map("mac-ip", {"evpn": {"router-mac": OTHER_RMAC}})
    hosts = new_hosts()
    offer((host_route(*host, rmac=None) for host in hosts), marker=False)
    check_hosts(hosts, True)
    soon(check_peer_rmac, OTHER_RMAC)


@pytest.mark.parametrize(
    "usable_first", [True, False], ids=["usable-first", "usable-second"]
)
def test_two_paths_of_a_host(usable_first):
    """A peer has a host under two route distinguishers, and one of the two
    routes has no router MAC. t10 has the host by the other one: it is there
    while that route is, and not when only the one without is left."""

    def nexthops(ip):
        show = "show bgp vrf t10 %s unicast %s json"
        out = leaf2().vtysh_cmd(
            show % ("ipv6" if ":" in ip else "ipv4", prefix_of(ip)), isjson=True
        )
        return len(out.get("paths", []))

    def check_paths(ip, count):
        have = nexthops(ip)
        return None if have == count else "%d paths of %s in t10" % (have, ip)

    hosts = new_hosts()
    usable = [host_route(*host) for host in hosts]
    other = [host_route(*host, rmac=None, rd=L2VNI + 1) for host in hosts]
    offer(usable if usable_first else other)
    offer(usable + other)
    check_hosts(hosts, True)
    for _, ip in hosts:
        soon(check_paths, ip, 1)
    offer(other)
    check_hosts(hosts, False)


def test_two_router_macs_of_a_peer():
    """Two hosts of one peer come with two router MACs. The kernel has one for
    the peer's tunnel address, the one that came last."""

    first, second = new_hosts(), new_hosts()
    routes = [host_route(*host) for host in first]
    offer(routes, marker=False)
    check_hosts(first, True)
    expect(check_peer_rmac, PEER_RMAC)
    routes += [host_route(*host, rmac=OTHER_RMAC) for host in second]
    offer(routes, marker=False)
    check_hosts(first + second, True)
    soon(check_peer_rmac, OTHER_RMAC)
