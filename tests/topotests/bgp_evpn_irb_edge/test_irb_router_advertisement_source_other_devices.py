#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Devices that are not the SVI of the bridge domain: a down VLAN
interface with the same ID, the SVI back, a tunnel over the SVI.

Topology, fixtures and helpers: irb_router_advertisement_source_common.py.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import (
    HOSTS,
    LEAVES,
    check_vteps,
    expect,
    unique_ip,
    unique_ip6,
    unique_mac,
    zebra_mac,
    zebra_neigh,
)
from irb_ra_common import (
    Capture,
    check_default_routes,
    check_ra_oper,
    check_route,
    check_routers,
)
from irb_router_advertisement_source_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module_unique as setup_module,
    teardown_module,
    H1DEV,
    ROUTE,
    UNIQUE,
    _tgen,
    apply,
    kernel_ll,
    nd,
    nd_sent,
    router_lifetimes,
    routers,
    svi_back,
    wait_sent,
)

import pytest

pytestmark = pytestmark + [
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    )
]


def test_a_down_vlan_interface_with_the_same_id_changes_nothing():
    """The bridge can carry a second VLAN interface with the same VLAN ID,
    an 802.1ad one next to the 802.1Q SVI. It is down. The bridge domain's
    SVI is still the one that works: leaf1 goes on advertising from it, h1
    keeps its router, and leaf2 keeps the EVPN routes of leaf1's unique
    MAC and address."""
    tgen = _tgen()
    h1, leaf1, leaf2 = (tgen.gears[n] for n in ("h1", "leaf1", "leaf2"))
    both = routers(*LEAVES)
    mac, address = unique_mac("leaf1", 100), unique_ip6("leaf1", 100)

    def peer_has_routes():
        if not zebra_mac(leaf2, 100, mac):
            return "leaf2 has no EVPN MAC %s" % mac
        if not zebra_neigh(leaf2, 100, address):
            return "leaf2 has no EVPN neighbor %s" % address
        return None

    apply(leaf1, dict(UNIQUE))
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="vlan100", count=40)
    expect(check_routers, h1, H1DEV, both, count=40)
    expect(peer_has_routes, count=40)

    leaf1.cmd_raises(
        "ip link add link bridge name vlan100ad type vlan proto 802.1ad id 100"
    )
    wait_sent(leaf1, 3)
    assert check_ra_oper(leaf1, 100, "sending", oper_device="vlan100") is None
    assert peer_has_routes() is None
    assert check_default_routes(h1, H1DEV, both) is None
    # and once more: the sibling is added to zebra's list a second time
    leaf1.cmd_raises("ip link del vlan100ad")
    leaf1.cmd_raises(
        "ip link add link bridge name vlan100ad type vlan proto 802.1ad id 100"
    )
    wait_sent(leaf1, 3)
    assert check_ra_oper(leaf1, 100, "sending", oper_device="vlan100") is None
    assert peer_has_routes() is None
    leaf1.cmd_raises("ip link del vlan100ad")
    expect(check_route, h1, H1DEV, ROUTE, both)


def test_ipv6_nd_stays_quiet_when_the_svi_comes_back():
    """The IRB's router is switched off and 'ipv6 nd' is configured on
    leaf1's SVI, where it rests. The SVI goes down, next to a second VLAN
    interface with the same VLAN ID in the same VRF that is down too: with
    two candidates zebra cannot tell which one the bridge domain's SVI
    will be. When the SVI comes back, with a link-local that is usable at
    once, zebra matches it to the bridge domain before the interface
    sends anything of its own: h1 hears no advertisement of the interface
    and has no router at leaf1. Only without router-advertisement does
    the interface advertise."""
    tgen = _tgen()
    h1, leaf1, leaf2 = (tgen.gears[n] for n in ("h1", "leaf1", "leaf2"))
    mine, both = kernel_ll("leaf1"), routers(*LEAVES)

    apply(leaf1, dict(UNIQUE, **{"admin-state": "disable"}))
    expect(check_ra_oper, leaf1, 100, "disabled", oper_device=None)
    expect(check_default_routes, h1, H1DEV, routers("leaf2"), count=10)
    nd(leaf1, "vlan100", 77)
    # no duplicate address detection and no wait before it: the
    # link-local is usable the moment the SVI is up
    leaf1.cmd_raises("sysctl -w net.ipv6.conf.vlan100.dad_transmits=0")
    leaf1.cmd_raises("sysctl -w net.ipv6.conf.vlan100.router_solicitation_delay=0")
    leaf1.cmd_raises(
        "ip link add link bridge name vlan100ad type vlan proto 802.1ad id 100"
    )
    leaf1.cmd_raises("ip link set vlan100ad master t10")
    leaf1.cmd_raises("ip link set vlan100 down")

    cap = Capture(h1, H1DEV)
    svi_back(leaf1)
    expect(check_vteps, tgen, count=60)
    wait_sent(leaf2, 3)
    ras, _ = cap.stop()
    assert ras and not [r for r in ras if r["lifetime"] == 77], ras
    assert not [r for r in ras if r["src"] == mine], ras
    assert check_default_routes(h1, H1DEV, routers("leaf2")) is None

    # without router-advertisement the SVI is the interface's
    apply(leaf1, None)
    expect(
        lambda: None
        if [t for t in router_lifetimes(h1, H1DEV, mine) if t and t <= 77]
        else "h1 default route through leaf1: %s" % router_lifetimes(h1, H1DEV, mine),
        count=20,
    )

    leaf1.cmd_raises("ip link del vlan100ad")
    leaf1.cmd_raises("sysctl -w net.ipv6.conf.vlan100.dad_transmits=1")
    leaf1.cmd_raises("sysctl -w net.ipv6.conf.vlan100.router_solicitation_delay=1")
    apply(leaf1, dict(UNIQUE))
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="vlan100", count=60)
    nd(leaf1, "vlan100", None)
    expect(check_routers, h1, H1DEV, both, count=40)
    expect(check_route, h1, H1DEV, ROUTE, both)


def test_a_tunnel_over_the_svi_is_not_the_bridge_domain():
    """The IRB's router advertisements silence 'ipv6 nd' on the SVI and on
    the macvlans on it: their hosts are the bridge domain's. A GRETAP
    tunnel that only uses the SVI as its transport has hosts of its own,
    and 'ipv6 nd' on it goes on. h1 is the far end of such a tunnel and
    keeps hearing its lifetime there, while the macvlan's lifetime never
    shows on the bridge domain."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    ends = (unique_ip("leaf1", 100), HOSTS["h1"]["ip"])

    apply(leaf1, dict(UNIQUE))
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="vlan100", count=40)
    leaf1.cmd_raises(
        "ip link add gt100 type gretap local %s remote %s dev vlan100" % ends
    )
    leaf1.cmd_raises("ip link set gt100 up")
    h1.cmd_raises(
        "ip link add gt100 type gretap local %s remote %s dev %s"
        % (ends[1], ends[0], H1DEV)
    )
    h1.cmd_raises("ip link set gt100 up")
    nd(leaf1, "gt100", 79, vrf=None)
    nd(leaf1, "gw100b", 78)

    inside, outside = Capture(h1, "gt100"), Capture(h1, H1DEV)
    base = nd_sent(leaf1, "gt100")
    expect(
        lambda: None
        if nd_sent(leaf1, "gt100") >= base + 3
        else nd_sent(leaf1, "gt100"),
        count=30,
    )
    wait_sent(leaf1, 2)
    ras, _ = inside.stop()
    assert ras and {r["lifetime"] for r in ras} == {79}, ras
    ras, _ = outside.stop()
    assert ras and not [r for r in ras if r["lifetime"] in (78, 79)], ras

    nd(leaf1, "gt100", None, vrf=None)
    nd(leaf1, "gw100b", None)
    leaf1.cmd_raises("ip link del gt100")
    h1.cmd_raises("ip link del gt100")
