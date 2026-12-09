#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Where a router that was down ends, and a router that leaves with
more than one advertisement holds or as no default router.

Topology, fixtures and helpers: irb_router_advertisement_source_common.py.
"""

import os
import sys

import json

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import (
    LEAVES,
    ROOT,
    addr,
    any_mac,
    check_vteps,
    config,
    edit_ok,
    keep_bgp,
    eui64_ll,
    expect,
    services,
    unique_ip6,
    unique_mac,
    vpls,
)
from irb_ra_common import (
    Capture,
    check_default_routes,
    check_onlink,
    check_ra_oper,
    check_route,
    check_routers,
    is_final,
    ra_oper,
)
from irb_router_advertisement_source_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module_unique as setup_module,
    teardown_module,
    FAST,
    H1DEV,
    LASTING,
    ROUTE,
    UNIQUE,
    _tgen,
    apply,
    irb100,
    kernel_ll,
    onlink,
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


def test_a_router_that_was_down_ends_at_its_old_address():
    """leaf1's SVI is down, so its router cannot say goodbye, and h1
    keeps it and the route through it. While it is down a commit gives
    the router another link-local, and the old one is taken off the SVI.
    When the SVI is back leaf1 first ends the router at the old address,
    from that address although the SVI no longer has it, and h1 drops it
    and its route. Then the router at the new address starts."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    old, new = kernel_ll("leaf1"), "fe80::f00:0:0:11"
    both = routers(*LEAVES)
    expect(check_routers, h1, H1DEV, both, count=40)
    expect(check_route, h1, H1DEV, ROUTE, both)

    leaf1.cmd_raises("ip link set vlan100 down")
    expect(check_ra_oper, leaf1, 100, "not-bound", oper_device=None)
    apply(leaf1, dict(UNIQUE), unique_link_local=new)
    assert check_default_routes(h1, H1DEV, both) is None
    assert check_route(h1, H1DEV, ROUTE, both) is None

    cap = Capture(h1, H1DEV)
    # up without the kernel's link-local: only the new one
    leaf1.cmd_raises("ip link set vlan100 addrgenmode none")
    leaf1.cmd_raises("ip link set vlan100 up")
    leaf1.cmd_raises(
        "ip addr replace %s/64 dev vlan100 nodad" % unique_ip6("leaf1", 100)
    )
    addr(leaf1, "vlan100", new + "/64")
    expect(
        check_ra_oper,
        leaf1,
        100,
        "sending",
        oper_device="vlan100",
        oper_source_address=new,
        count=60,
    )
    want = {new: unique_mac("leaf1", 100)}
    want.update(routers("leaf2"))
    expect(check_routers, h1, H1DEV, want, count=10)
    expect(check_route, h1, H1DEV, ROUTE, [new] + list(routers("leaf2")))
    wait_sent(leaf1, 1)
    ras, _ = cap.stop()
    last = [r for r in ras if r["src"] == old]
    assert len(last) == 1 and is_final(last[0]), ras
    assert last[0]["routes"] == [(ROUTE, 0, 0)], last
    assert last[0]["smac"] == unique_mac("leaf1", 100), last
    first = [r for r in ras if r["src"] == new]
    assert first and first[0]["time"] > last[0]["time"], ras
    expect(check_vteps, tgen, count=60)

    # back to the kernel's link-local
    leaf1.cmd_raises("ip link set vlan100 addrgenmode eui64")
    addr(leaf1, "vlan100", old + "/64")
    apply(leaf1, dict(UNIQUE))
    expect(check_ra_oper, leaf1, 100, "sending", oper_source_address=old)
    addr(leaf1, "vlan100", new + "/64", add=False)
    expect(check_routers, h1, H1DEV, both, count=40)
    expect(check_route, h1, H1DEV, ROUTE, both)


def test_a_router_that_was_down_ends_at_an_address_the_device_keeps():
    """As the test before, but the SVI keeps the old link-local, in use
    again before the new one is there, and has 'ipv6 nd' configured. That
    rests on a bridge domain with router-advertisement, so nobody
    advertises the old address meanwhile, and when the IRB takes the SVI
    for the new address the old one says goodbye first, with the route h1
    has through it. h1 has the route through the new address only."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    old, new = kernel_ll("leaf1"), "fe80::f00:0:0:11"
    both = routers(*LEAVES)
    own = "configure terminal\ninterface vlan100 vrf t10\n"
    expect(check_routers, h1, H1DEV, both, count=40)
    expect(check_route, h1, H1DEV, ROUTE, both)

    config(
        leaf1,
        own + "no ipv6 nd suppress-ra\nipv6 nd ra-interval 3\nipv6 nd ra-lifetime 77\n",
    )
    leaf1.cmd_raises("ip link set vlan100 down")
    expect(check_ra_oper, leaf1, 100, "not-bound", oper_device=None)
    apply(leaf1, dict(UNIQUE), unique_link_local=new)

    def old_in_use():
        out = json.loads(leaf1.cmd_raises("ip -6 -j addr show dev vlan100"))
        for a in out[0].get("addr_info", []):
            if a.get("local") == old and not a.get("tentative"):
                return None
        return "%s is not in use on vlan100: %s" % (old, out)

    cap = Capture(h1, H1DEV)
    svi_back(leaf1)
    expect(old_in_use, count=30)
    expect(check_ra_oper, leaf1, 100, "no-source-address", oper_device=None)
    addr(leaf1, "vlan100", new + "/64")
    expect(
        check_ra_oper,
        leaf1,
        100,
        "sending",
        oper_device="vlan100",
        oper_source_address=new,
        count=60,
    )
    want = {new: unique_mac("leaf1", 100)}
    want.update(routers("leaf2"))
    expect(check_routers, h1, H1DEV, want, count=10)
    expect(check_route, h1, H1DEV, ROUTE, [new] + list(routers("leaf2")))
    wait_sent(leaf1, 1)
    ras, _ = cap.stop()
    # one packet from the old address: its goodbye. The interface's own
    # configuration sent nothing from it, nor from anywhere
    from_old = [r for r in ras if r["src"] == old]
    assert len(from_old) == 1 and is_final(from_old[0]), ras
    assert from_old[0]["routes"] == [(ROUTE, 0, 0)], from_old
    assert not [r for r in ras if r["lifetime"] == 77], ras
    expect(check_vteps, tgen, count=60)

    apply(leaf1, dict(UNIQUE))
    expect(check_ra_oper, leaf1, 100, "sending", oper_source_address=old)
    addr(leaf1, "vlan100", new + "/64", add=False)
    config(
        leaf1,
        own + "ipv6 nd suppress-ra\nno ipv6 nd ra-lifetime\nno ipv6 nd ra-interval\n",
    )
    expect(check_routers, h1, H1DEV, both, count=40)
    expect(check_route, h1, H1DEV, ROUTE, both)


def test_a_router_leaves_with_more_routes_than_one_advertisement_holds():
    """leaf1 advertises 60 routes, a commit replaces them by 60 others,
    and before the old ones are withdrawn three times leaf1 stops. h1
    holds 120 routes through it, more than one advertisement can end: the
    final one takes two packets, and h1 has no route through leaf1 left."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    mine = kernel_ll("leaf1")

    def routes(group):
        return ["2001:db8:%x::/48" % (group << 8 | i) for i in range(60)]

    def through_leaf1():
        out = h1.cmd_raises("ip -6 route show dev %s proto ra via %s" % (H1DEV, mine))
        return [line.split()[0] for line in out.splitlines() if "/48" in line]

    def has(want):
        got = sorted(through_leaf1())
        return None if got == sorted(want) else "h1 routes through leaf1: %s" % got

    first, second = routes(0xE0), routes(0xE1)
    many = dict(LASTING, source={"unique": [None]})
    many["route"] = [{"prefix": p, "lifetime": "infinite"} for p in first]
    apply(leaf1, many)
    expect(has, first)
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)

    cap = Capture(h1, H1DEV)
    many["route"] = [{"prefix": p, "lifetime": "infinite"} for p in second]
    apply(leaf1, many)
    # h1 has the new routes: leaf1 holds 120 now, and 60 of them are on their way out
    expect(lambda: None if set(second) <= set(through_leaf1()) else through_leaf1())
    assert ra_oper(leaf1, 100)["pending-withdrawals"] > 0
    apply(leaf1, dict(many, **{"admin-state": "disable"}))
    expect(check_ra_oper, leaf1, 100, "disabled", oper_device=None)
    expect(has, [])
    ras, _ = cap.stop()
    last = [r for r in ras if r["src"] == mine and is_final(r)]
    assert len(last) == 2, last
    ended = {r[0] for packet in last for r in packet["routes"]}
    # every route of the configuration, and every older one not yet
    # withdrawn three times: more than the 90 one packet holds
    assert set(second) <= ended <= set(first + second) and len(ended) > 90, ended
    assert all(r[2] == 0 for packet in last for r in packet["routes"]), last
    assert last[1]["time"] - last[0]["time"] < 1, last

    apply(leaf1, dict(UNIQUE))
    expect(check_route, h1, H1DEV, ROUTE, routers(*LEAVES))


def test_a_router_that_is_no_default_router_leaves_a_link():
    """leaf1's unique router is no default router: router-lifetime 0, an
    on-link prefix that never runs out, no route. One commit moves it to
    the other bridge domain and takes the prefix out, and vlan100 stays
    up. The router has no route to end, yet its final advertisement goes
    out on the old link and withdraws the prefix: h1 no longer has it
    on-link."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    here, there = kernel_ll("leaf1"), eui64_ll(any_mac(200))
    prefix = "2001:db8:a300::/64"
    quiet = dict(FAST, source={"unique": [None]})
    quiet.update({"router-lifetime": 0, "auto-prefixes": "disable"})

    apply(leaf1, dict(quiet, prefix=[onlink(prefix)]))
    expect(check_onlink, h1, H1DEV, prefix)
    expect(check_routers, h1, H1DEV, routers("leaf2"), count=10)
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)

    cap = Capture(h1, H1DEV)
    bd100, bd200 = vpls(100, irb100("leaf1", quiet)), vpls(200)
    bd100["domain"][0]["evpn"]["vni"] = 200
    bd200["domain"][0]["evpn"]["vni"] = 100
    edit_ok(leaf1, "replace", ROOT, keep_bgp(leaf1, services(bd100, bd200)))
    expect(
        check_ra_oper,
        leaf1,
        100,
        "sending",
        oper_device="vlan200",
        oper_source_address=there,
        pending_withdrawals=0,
        count=60,
    )
    expect(check_onlink, h1, H1DEV, prefix, present=False)
    wait_sent(leaf1, 1)
    ras, _ = cap.stop()
    mine = [r for r in ras if r["src"] == here]
    last = [r for r in mine if is_final(r)]
    assert len(last) == 1 and last == mine[-1:], mine
    assert last[0]["prefixes"] == [(prefix, 1, 0, 0, 0)], last
    assert not last[0]["routes"] and not last[0]["rdnss"], last
    assert (last[0]["hop"], last[0]["mtu"]) == (0, None), last

    apply(leaf1, dict(UNIQUE))
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="vlan100", count=60)
    expect(check_route, h1, H1DEV, ROUTE, routers(*LEAVES))
