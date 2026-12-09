#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Retiring a router that moves between nodes, and a device deleted
while it sends.

Topology, fixtures and helpers: irb_router_advertisement_source_common.py.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import (
    LEAVES,
    VLL,
    VMAC6,
    addr,
    expect,
    vip6,
)
from irb_ra_common import (
    Capture,
    check_default_routes,
    check_ra_oper,
    check_route,
    check_routers,
    default_routers,
    is_final,
    ra_oper,
    ra_sent,
)
from irb_router_advertisement_source_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module,
    teardown_module,
    FAST,
    H1DEV,
    LASTING,
    ROUTE,
    ROUTE2,
    _tgen,
    apply,
    gw100v6,
    wait_sent,
    wait_sent_to_all,
)

import pytest

pytestmark = pytestmark + [
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    )
]


def test_retiring_a_router_that_moves_between_nodes():
    """With redundancy-mode external-vrrp leaf1 is active, and h1 has the
    default route and three routes that never run out through the shared
    router. The standby leaf2 never advertised any of them.

    One route is retired the way the guide says: its lifetime 0, kept in
    the configuration, the router lifetime and the second route unchanged.
    leaf2 gets that first and says nothing, also its count of
    advertisements to all nodes stands still. Then the addresses move to
    leaf2: its advertisements take that one route from h1 and leave the
    default route and the second route. The third route is taken straight
    out of both configurations instead: leaf2 never advertised it and
    leaf1 is silent, so h1 keeps it, as the guide says. leaf1 gets the
    commit last, as the standby, and its own count of what it owes stays.

    Then the whole router is retired: router-lifetime 0 and every route at
    lifetime 0, three advertisements to all nodes, and both switch off in
    silence."""
    tgen = _tgen()
    h1, leaf1, leaf2 = (tgen.gears[n] for n in ("h1", "leaf1", "leaf2"))
    route3 = "2001:db8:f02::/48"
    infinite = 0xFFFFFFFF

    def routes(**lifetimes):
        named = {"one": ROUTE, "two": ROUTE2, "three": route3}
        return [{"prefix": named[k], "lifetime": v} for k, v in lifetimes.items()]

    serving = dict(
        LASTING, route=routes(one="infinite", two="infinite", three="infinite")
    )
    one_gone = dict(LASTING, route=routes(one=0, two="infinite"))
    retired = dict(FAST, route=routes(one=0, two=0, three=0))
    retired["router-lifetime"] = 0

    def hold(leaf, has):
        "Give the leaf's device the set's IPv6 addresses, or take them."
        for a in (VLL + "/64", vip6(100) + "/128"):
            addr(leaf, "gw100v6", a, add=has)

    def standby(leaf, **leaves):
        expect(check_ra_oper, leaf, 100, "standby", oper_device=None, **leaves)

    # leaf2 is the standby before the routes come: it never advertises them
    apply(leaf2, dict(FAST), external=True)
    hold(leaf2, False)
    standby(leaf2)
    for name in LEAVES:
        apply(tgen.gears[name], serving, external=True)
    standby(leaf2)
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)
    expect(check_routers, h1, H1DEV, {VLL: VMAC6}, count=60)
    for route in (ROUTE, ROUTE2, route3):
        expect(check_route, h1, H1DEV, route, [VLL])

    # the standby first: it sends nothing, h1 keeps everything
    idle = ra_oper(leaf2, 100)
    apply(leaf2, one_gone, external=True)
    standby(leaf2)
    wait_sent_to_all(leaf1, 2)
    now = ra_oper(leaf2, 100)
    assert (now["sent"], now["sent-to-all-nodes"]) == (
        idle["sent"],
        idle["sent-to-all-nodes"],
    ), now
    assert check_default_routes(h1, H1DEV, {VLL: VMAC6}) is None
    assert check_route(h1, H1DEV, ROUTE, [VLL]) is None

    # the addresses move: leaf2 retires the one route and nothing else
    cap = Capture(h1, H1DEV)
    hold(leaf1, False)
    hold(leaf2, True)
    standby(leaf1)
    expect(check_ra_oper, leaf2, 100, "sending", oper_device="gw100v6")
    expect(check_route, h1, H1DEV, ROUTE, [])
    wait_sent_to_all(leaf2, 3)
    expect(check_routers, h1, H1DEV, {VLL: VMAC6})
    assert check_route(h1, H1DEV, ROUTE2, [VLL]) is None
    # taken straight out, and nobody who advertised it sends: h1 keeps it
    assert check_route(h1, H1DEV, route3, [VLL]) is None

    # the former active node last: it is silent, and its count is its own
    apply(leaf1, one_gone, external=True)
    standby(leaf1, pending_withdrawals=2)
    ras, _ = cap.stop()
    assert not [r for r in ras if is_final(r)], ras
    told = [r for r in ras if r["src"] == VLL and (ROUTE, 0, 0) in r["routes"]]
    assert len(told) >= 3, ras
    for r in told:
        assert r["lifetime"] == 9000 and r["slla"] == VMAC6, r
        assert sorted(r["routes"]) == [(ROUTE, 0, 0), (ROUTE2, 0, infinite)], r

    # the whole router
    apply(leaf2, retired, external=True)
    expect(lambda: None if default_routers(h1, H1DEV) == [] else "h1 has a router")
    for route in (ROUTE2, route3):
        expect(check_route, h1, H1DEV, route, [])
    wait_sent_to_all(leaf2, 3)
    apply(leaf1, retired, external=True)
    standby(leaf1)

    cap = Capture(h1, H1DEV)
    off = dict(retired, **{"admin-state": "disable"})
    for name in LEAVES:
        apply(tgen.gears[name], off, external=True)
        expect(check_ra_oper, tgen.gears[name], 100, "disabled", oper_device=None)
    ras, _ = cap.stop()
    assert not [r for r in ras if is_final(r)], ras
    assert default_routers(h1, H1DEV) == []

    # both active again, as all-active nodes
    hold(leaf1, True)
    for name in LEAVES:
        apply(tgen.gears[name], dict(FAST))
        expect(check_ra_oper, tgen.gears[name], 100, "sending", oper_device="gw100v6")
    expect(check_routers, h1, H1DEV, {VLL: VMAC6}, count=60)


def test_device_deleted_while_it_sends():
    """The macvlan that sends is deleted: the node reads no-device and
    sends nothing, and sends again from a new device with the set's MAC."""
    tgen = _tgen()
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    leaf1.cmd_raises("ip link del gw100v6")
    expect(
        check_ra_oper,
        leaf1,
        100,
        "no-device",
        "no device with MAC %s" % VMAC6,
        oper_device=None,
    )
    sent = ra_sent(leaf1, 100)
    wait_sent(leaf2, 2)
    assert ra_sent(leaf1, 100) == sent
    gw100v6(leaf1)
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="gw100v6")
    wait_sent(leaf1, 2)
