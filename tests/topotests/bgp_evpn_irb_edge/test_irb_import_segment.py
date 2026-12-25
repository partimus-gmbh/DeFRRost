#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The router MAC of a peer whose hosts are on a remote Ethernet segment.

The host routes of a segment use a next hop group, and bgpd gives zebra the
router MAC of each of its members from the routes of the segment's hosts. It
is a MAC one of these routes has now: a host without one does not stand in the
way of another that has it, and a peer that takes another router MAC is
reached by the new one.

Routes and checks: irb_import_common.py. No marker here: its route would bring
the peer's router MAC by another way.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.topogen import get_topogen

from irb_edge_common import expect, set_setting
from irb_receive_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module_l3vni as setup_module,
    teardown_module,
    INJ_IP,
    INJ_RD,
    check_neigh,
)
from irb_import_common import (
    L2VNI,
    MULTICAST,
    OTHER_RMAC,
    PEER_RMAC,
    check_tenant,
    host_route,
    kernel_nexthop,
    leaf2,
    mac_of,
    new_hosts,
    offer,
    prefix_of,
    soon,
    zebra_rmacs,
)

GROUPS = "multihoming/es-host-routes-use-nexthop-group"
FAR_ESI = "03:44:38:39:ff:ff:09:00:00:09"


def segment():
    "The Ethernet A-D routes of the peer for the segment and its EVI."
    route = {
        "type": 1,
        "esi": FAR_ESI,
        "rt": "65000:%d" % L2VNI,
        "nexthop": INJ_IP,
    }
    return [
        dict(route, rd=INJ_RD % 5, etag=4294967295, vni=0),
        dict(route, rd=INJ_RD % L2VNI, etag=0, vni=L2VNI),
    ]


def on_segment(hosts, rmac):
    return [host_route(*host, rmac=rmac, esi=FAR_ESI) for host in hosts]


def check_nexthop(rmac):
    "zebra and the kernel send to the peer by rmac, in both families."
    kernel = [
        [e for e in kernel_nexthop(v6) if INJ_IP in e.split()[0]]
        for v6 in (False, True)
    ]
    if zebra_rmacs() == [rmac] and all(
        len(entries) == 1 and rmac in entries[0] for entries in kernel
    ):
        return None
    return "%s, expected %s: zebra has %s, the kernel %s" % (
        INJ_IP,
        rmac,
        zebra_rmacs(),
        kernel,
    )


def check_no_nexthop():
    "There is no router MAC of the peer, in zebra and in the kernel."
    kernel = [e for v6 in (False, True) for e in kernel_nexthop(v6)]
    kernel = [e for e in kernel if INJ_IP in e.split()[0]]
    if not kernel and not zebra_rmacs():
        return None
    return "%s: zebra has %s, the kernel %s" % (INJ_IP, zebra_rmacs(), kernel)


def test_host_with_a_router_mac_after_one_without():
    "The first host of the segment has no router MAC, the next one has."
    first, second = new_hosts(), new_hosts()
    offer(segment() + on_segment(first, None), marker=False)
    for number, ip in first:
        expect(check_neigh, leaf2(), L2VNI, ip, "remote", mac_of(number))
    offer(
        segment() + on_segment(first, None) + on_segment(second, PEER_RMAC),
        marker=False,
    )
    for _, ip in second:
        expect(check_tenant, prefix_of(ip), True)
    soon(check_nexthop, PEER_RMAC)


def test_peer_takes_another_router_mac():
    "The hosts of the segment stay, their peer sends them with another router MAC."
    hosts = new_hosts()
    offer(segment() + on_segment(hosts, PEER_RMAC), marker=False)
    for _, ip in hosts:
        expect(check_tenant, prefix_of(ip), True)
    expect(check_nexthop, PEER_RMAC)
    offer(segment() + on_segment(hosts, OTHER_RMAC), marker=False)
    soon(check_nexthop, OTHER_RMAC)


def test_host_with_a_router_mac_after_one_with_a_group_mac():
    "The first host of the segment has a group address for a router MAC."
    first, second = new_hosts(), new_hosts()
    routes = segment() + on_segment(first, MULTICAST)
    offer(routes, marker=False)
    for number, ip in first:
        expect(check_neigh, leaf2(), L2VNI, ip, "remote", mac_of(number))
    offer(routes + on_segment(second, PEER_RMAC), marker=False)
    for _, ip in second:
        expect(check_tenant, prefix_of(ip), True)
    soon(check_nexthop, PEER_RMAC)


def test_the_last_router_mac_goes():
    """The one host of the segment with a router MAC is withdrawn, one without
    stays. The peer is a member of the segment still, by its Ethernet A-D
    routes, and there is no router MAC to send to it by. The next host brings
    it."""

    def check_member():
        out = leaf2().vtysh_cmd("show bgp l2vpn evpn es %s json" % FAR_ESI, isjson=True)
        vteps = [v.get("vtep_ip") for v in out.get("vteps", [])]
        return None if vteps == [INJ_IP] else "the segment's VTEPs: %s" % out

    without, good = new_hosts(), new_hosts()
    offer(segment() + on_segment(good, PEER_RMAC), marker=False)
    for _, ip in good:
        expect(check_tenant, prefix_of(ip), True)
    soon(check_nexthop, PEER_RMAC)
    rest = segment() + on_segment(without, None)
    offer(rest + on_segment(good, PEER_RMAC), marker=False)
    for number, ip in without:
        expect(check_neigh, leaf2(), L2VNI, ip, "remote", mac_of(number))
    offer(rest, marker=False)
    for _, ip in good:
        expect(check_tenant, prefix_of(ip), False)
    soon(check_no_nexthop)
    expect(check_member)
    offer(rest + on_segment(good, PEER_RMAC), marker=False)
    for _, ip in good:
        expect(check_tenant, prefix_of(ip), True)
    soon(check_nexthop, PEER_RMAC)


@pytest.fixture
def groups():
    "groups(value) sets whether host routes use the group of their segment."

    # no host route of an earlier test goes through the change
    def bind(value):
        offer([], marker=False)
        set_setting(leaf2(), GROUPS, value, "domain")

    yield bind
    bind(None)


@pytest.mark.parametrize("value", [None, "enable", "disable"])
def test_host_without_a_router_mac_and_the_groups(groups, value):
    """A host of the segment without a router MAC is none of the tenant,
    whether the host routes use the segment's group or not. The one beside it
    is, by its router MAC."""
    groups(value)
    without, good = new_hosts(), new_hosts()
    offer(segment() + on_segment(good, PEER_RMAC), marker=False)
    for _, ip in good:
        expect(check_tenant, prefix_of(ip), True)
    soon(check_nexthop, PEER_RMAC)
    offer(
        segment() + on_segment(good, PEER_RMAC) + on_segment(without, None),
        marker=False,
    )
    for number, ip in without:
        expect(check_neigh, leaf2(), L2VNI, ip, "remote", mac_of(number))
    for _, ip in without:
        soon(check_tenant, prefix_of(ip), False)
    for _, ip in good:
        expect(check_tenant, prefix_of(ip), True)
    soon(check_nexthop, PEER_RMAC)


@pytest.fixture
def zebra_away():
    "zebra of leaf2 is away until the function this gives is called."
    tgen = get_topogen()

    def back():
        if state.pop("away", None):
            start_router_daemons(tgen, "leaf2", ["zebra"])

    state = {"away": True}
    kill_router_daemons(tgen, "leaf2", ["zebra"], save_config=False)
    yield back
    back()


def check_chosen(rmac):
    "bgpd has chosen this router MAC for the peer in t10, None: no MAC."
    out = leaf2().vtysh_cmd("show bgp l2vpn evpn next-hops json", isjson=True)
    have = [n["rmac"] for n in out if n["ip"].replace("::ffff:", "") == INJ_IP]
    return None if have == ([rmac] * 2 if rmac else []) else "chosen: %s" % out


def on_wire(rmac):
    "The one host of the segment, before zebra goes."
    hosts = new_hosts()
    offer(segment() + on_segment(hosts, rmac), marker=False)
    for _, ip in hosts:
        expect(check_tenant, prefix_of(ip), True)
    expect(check_nexthop, rmac)
    return hosts


def test_another_router_mac_while_zebra_is_away(request):
    "The new zebra gets the router MAC that was chosen meanwhile."
    hosts = on_wire(PEER_RMAC)
    back = request.getfixturevalue("zebra_away")
    offer(segment() + on_segment(hosts, OTHER_RMAC), marker=False)
    expect(check_chosen, OTHER_RMAC)
    back()
    expect(check_nexthop, OTHER_RMAC, count=60)
    for _, ip in hosts:
        expect(check_tenant, prefix_of(ip), True, count=60)


def test_the_last_router_mac_goes_while_zebra_is_away(request):
    "The new zebra gets none for the peer."
    hosts = on_wire(PEER_RMAC)
    back = request.getfixturevalue("zebra_away")
    offer(segment() + on_segment(hosts, None), marker=False)
    expect(check_chosen, None)
    back()
    # a host off the segment gives the peer a router MAC, and takes it along
    off_segment = [host_route(*host, rmac=OTHER_RMAC) for host in new_hosts()]
    rest = segment() + on_segment(hosts, None)
    offer(rest + off_segment, marker=False)
    expect(check_nexthop, OTHER_RMAC, count=60)
    offer(rest, marker=False)
    soon(check_no_nexthop)
    for _, ip in hosts:
        expect(check_tenant, prefix_of(ip), False)
