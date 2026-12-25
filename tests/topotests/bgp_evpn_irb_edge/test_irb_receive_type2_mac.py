#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
MAC/IP routes (type 2) whose MAC address is no address of a host: all
zero, a multicast group, broadcast.

The NLRI is well formed, so it is no malformed route and the setting
evpn-malformed-route-handling does not apply to it. bgpd ignores the route
with a line in its log that names the neighbor and the route (RFC 4271 6.3
for a prefix that is wrong in its meaning, which forbids a NOTIFICATION).
The other routes of its UPDATE are taken and the session stays.

The all-zero MAC has a second meaning on a VXLAN device: its entries are
the flood list, one per remote VTEP. A route of that MAC, or its
withdrawal, must not change them. The route names leaf1's VTEP as its next
hop, which is in leaf2's flood list for leaf1's type-3 route.

A bridge takes a static entry of a group MAC on an access port. It is no
host either: the leaf originates no route for it.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import (
    LEAF_LO,
    ROOT,
    check_type2,
    check_vteps,
    edit_ok,
    expect,
    holds,
    std_services,
    type2,
    zebra_mac,
)
from irb_receive_common import (
    INJ_IP,
    _tgen,
    check_neigh_kernel,
    fdb_rows,
    reload_injector,
    setup_module,  # pylint: disable=unused-import
    teardown_module,  # pylint: disable=unused-import
)
from irb_receive_malformed_common import (
    CONTROL,
    MAC_A,
    MAC_C,
    POSITIONS,
    VALUES,
    VNI,
    accepted,
    bgpd_log,
    check_more_updates,
    check_routes_kept,
    check_triple,
    plain,
    raw,
    send_triple,
    session,
    set_handling,
    type2_nlri,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

ZERO = "00:00:00:00:00:00"
GROUP = "01:00:5e:00:00:05"
BROADCAST = "ff:ff:ff:ff:ff:ff"
MACS = [ZERO, GROUP, BROADCAST]
MAC_IDS = ["all-zero", "group", "broadcast"]
IPS = [None, "10.0.100.122", "2001:db8:100::122"]
IP_IDS = ["mac-only", "ipv4", "ipv6"]
BASE = [CONTROL, MAC_A]


def bad(mac, ip=None):
    "A route of mac behind leaf1's VTEP."
    return raw(type2_nlri(mac, ip), nexthop=LEAF_LO["leaf1"])


def rows(leaf, mac):
    "The kernel's FDB entries of mac on leaf's VXLAN device, in one order."
    found = [e for e in fdb_rows(leaf, mac) if e.get("ifname") == "vxlan0"]
    return sorted(json.dumps(e, sort_keys=True) for e in found)


def check_rows(leaf, mac, want):
    "The entries of mac on leaf's VXLAN device are want (rows())."
    got = rows(leaf, mac)
    if got != want:
        return "%s: FDB of %s on vxlan0 is %s, expected %s" % (
            leaf.name,
            mac,
            got,
            want,
        )
    return None


def malformed_routes(entry):
    "The malformed EVPN routes that a neighbor entry (session()) counts."
    return entry["addressFamilyInfo"]["l2VpnEvpn"].get("malformedRoutesReceived", 0)


def check_not_used(leaf2, before, mac):
    """leaf2 holds the two routes of the start and none of mac, on the
    session of before, and counted no malformed route."""
    result = check_routes_kept(leaf2, before, 2)
    if not result and zebra_mac(leaf2, VNI, mac):
        result = "leaf2: zebra has %s: %s" % (mac, zebra_mac(leaf2, VNI, mac))
    if not result and malformed_routes(session(leaf2)) != malformed_routes(before):
        result = "leaf2 counted a malformed route"
    return result


def announce_and_withdraw(tgen, route, check, *args):
    """The injector announces route on a session with the two routes of the
    start, then withdraws it. check(leaf2, before, *args) holds after
    each."""
    leaf2 = tgen.gears["leaf2"]
    base = [plain(mac) for mac in BASE]
    before = accepted(tgen)
    for routes in (base + [route], base):
        mark = session(leaf2)
        reload_injector(tgen, routes)
        expect(check_more_updates, leaf2, mark)
        expect(check, leaf2, before, *args)
        holds(check, leaf2, before, *args, seconds=2)


def test_evpn_convergence():
    """Both leaves see each other as remote VTEP and take the standard
    sets."""
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)
    for name in ("leaf1", "leaf2"):
        edit_ok(tgen.gears[name], "merge", ROOT, std_services(name))


@pytest.mark.parametrize("mac", MACS, ids=MAC_IDS)
def test_kernel_entries(mac):
    """The entries of the route's MAC on the VXLAN device stay as they are:
    the flood list with leaf1's VTEP for the all-zero MAC, none for a
    group."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    want = rows(leaf2, mac)
    if mac == ZERO:
        assert any(LEAF_LO["leaf1"] in e for e in want), want
    else:
        assert want == []
    announce_and_withdraw(tgen, bad(mac), lambda l, _: check_rows(l, mac, want))


@pytest.mark.parametrize("ip", IPS, ids=IP_IDS)
@pytest.mark.parametrize("mac", MACS, ids=MAC_IDS)
def test_not_used(mac, ip):
    """bgpd ignores the route, with an IP address and without one, and its
    withdrawal, and logs the neighbor and the route."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    text = "MAC address %s" % mac
    logged = len(bgpd_log(leaf2, text))
    announce_and_withdraw(tgen, bad(mac, ip), check_not_used, mac)
    lines = bgpd_log(leaf2, text)[logged:]
    assert lines, "leaf2 logged nothing about the route of %s" % mac
    for line in lines:
        assert INJ_IP in line and (ip is None or ip in line), line


@pytest.mark.parametrize("ip", IPS[1:], ids=IP_IDS[1:])
@pytest.mark.parametrize("mac", MACS, ids=MAC_IDS)
def test_no_neighbor(mac, ip):
    """The router sends nothing for the IP address of such a route to its
    MAC: the bridge domain's device has no neighbor entry of it."""
    tgen = _tgen()
    announce_and_withdraw(
        tgen, bad(mac, ip), lambda l, _: check_neigh_kernel(l, "vlan100", ip, False)
    )


@pytest.mark.parametrize("position", POSITIONS)
@pytest.mark.parametrize("mac", MACS, ids=MAC_IDS)
def test_beside_others(mac, position):
    "The other routes of the same UPDATE are taken."
    tgen = _tgen()
    before = send_triple(tgen, type2_nlri(mac), position)
    expect(check_triple, tgen.gears["leaf2"], before, (MAC_A, MAC_C))


@pytest.mark.parametrize("value", VALUES)
def test_every_malformed_route_handling(value):
    """No value of the setting for malformed routes makes the route end the
    session, disable the family or take other routes along."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    set_handling(leaf2, value)
    try:
        for mac in MACS:
            announce_and_withdraw(tgen, bad(mac), check_not_used, mac)
    finally:
        set_handling(leaf2, None)


def test_local_group_mac():
    """A static entry of a group MAC on leaf2's access port makes no route,
    one of a host's MAC beside it does."""
    tgen = _tgen()
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    host = "02:aa:00:00:03:05"
    for mac in (GROUP, host):
        leaf2.cmd_raises(
            "bridge fdb add %s dev leaf2-eth1 master static vlan 200" % mac
        )
    try:
        # zebra hands the entries on in their order: the group is through
        # when leaf1 has the host
        expect(check_type2, leaf1, leaf2, 200, present=[(host, None)], static=False)
        for leaf in (leaf1, leaf2):
            macs = [key[0] for key in type2(leaf, leaf2, 200)]
            assert GROUP not in macs, "%s has a route of %s" % (leaf.name, GROUP)
    finally:
        for mac in (GROUP, host):
            leaf2.cmd_raises(
                "bridge fdb del %s dev leaf2-eth1 master static vlan 200" % mac
            )
    expect(check_type2, leaf1, leaf2, 200, absent=[(host, None)], static=False)
