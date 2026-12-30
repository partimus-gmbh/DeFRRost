#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What a commit takes out of the advertisement is withdrawn, what it puts in
another place is sent in the new order.

Topology, fixtures and helpers: irb_router_advertisement_common.py.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.md_cli import md_ok
from irb_edge_common import (
    LEAVES,
    ROOT,
    VLL,
    VMAC6,
    expect,
)
from irb_ra_common import (
    Capture,
    INFINITE,
    PRF,
    check_no_repeats,
    check_onlink,
    check_paced,
    check_route,
    is_withdrawal,
    withdrawn,
)
from irb_router_advertisement_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module,
    teardown_module,
    FAST,
    H1DEV,
    PREFIX6,
    _tgen,
    apply,
    by_leaf,
    nothing_owed,
    wait_sent,
)


def test_dns_servers_and_domains_reordered():
    """A DNS server and a search domain go to another place, in a commit that
    changes nothing else: the advertisements after it have the new order and
    withdraw nothing."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    servers = ["2001:db8::53", "2001:db8::54", "2001:db8::55"]
    domains = ["a.example.org", "b.example.org", "c.example.org"]
    ra = dict(FAST)
    ra["dns"] = {"server": servers, "search-domain": domains}
    apply(tgen.gears["leaf2"], dict(FAST))
    apply(leaf1, ra)
    nothing_owed(tgen)

    dns = "%s/vpls[name='bd100']/irb/router-advertisement/dns" % ROOT
    cap = Capture(leaf1, "leaf1-eth0", underlay=True)
    wait_sent(leaf1, 1)
    md_ok(
        leaf1,
        [
            "edit-config exclusive",
            "edit move %s/server[.='%s'] first" % (dns, servers[2]),
            "edit move %s/search-domain[.='%s'] last" % (dns, domains[0]),
            "commit",
            "quit-config",
        ],
    )
    wait_sent(leaf1, 3)
    ras, _ = cap.stop()
    mine = by_leaf(ras, "leaf1")
    assert not [r for r in mine if withdrawn(r)], mine

    def order(r):
        return [s for _, s in r["rdnss"]], [d for _, d in r["dnssl"]]

    orders = [order(r) for r in mine]
    assert orders[0] == (servers, domains), orders
    want = (servers[2:] + servers[:2], domains[1:] + domains[:1])
    assert orders[-1] == want, orders
    # from one order to the other at once
    assert all(o in (orders[0], want) for o in orders), orders
    apply(leaf1, dict(FAST))


def test_what_a_commit_takes_out_is_withdrawn():
    """A prefix, a route, a DNS server and a search domain leave the
    configuration. Each leaf sends them with lifetime 0 in its next three
    advertisements, 3 seconds apart and next to what the configuration
    still has, and never again. pending-withdrawals counts down to 0. h1
    drops the route, which was valid for ever, and the on-link prefix. A
    search domain that only changes its spelling is not withdrawn. A
    route set to lifetime 0 is its own withdrawal."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    prefix, route = "2001:db8:9::/64", "2001:db8:f09::/48"
    keep = dict(FAST)
    keep["dns"] = {"server": ["2001:db8::53"], "search-domain": ["Example.com"]}
    more = dict(keep)
    more["prefix"] = [
        {"prefix": prefix, "autonomous": "disable", "valid-lifetime": "infinite"}
    ]
    more["route"] = [{"prefix": route, "lifetime": "infinite"}]
    more["dns"] = {
        "server": ["2001:db8::53", "2001:db8::54"],
        "search-domain": ["Example.com", "gone.example.org"],
    }
    for name in LEAVES:
        apply(tgen.gears[name], more)
    expect(check_route, h1, H1DEV, route, [VLL])
    expect(check_onlink, h1, H1DEV, prefix)
    nothing_owed(tgen)

    cap = Capture(leaf1, "leaf1-eth0", underlay=True)
    for name in LEAVES:
        wait_sent(tgen.gears[name], 1)
    for name in LEAVES:
        apply(tgen.gears[name], keep)
    for name in LEAVES:
        wait_sent(tgen.gears[name], 6)
    nothing_owed(tgen)
    ras, _ = cap.stop()
    assert check_paced(ras) is None and check_no_repeats(ras) is None

    gone = {
        "prefixes": [(prefix, 1, 0)],
        "routes": [route],
        "rdnss": ["2001:db8::54"],
        "dnssl": ["gone.example.org"],
    }
    for name in LEAVES:
        mine = by_leaf(ras, name)
        assert not [r for r in mine if is_withdrawal(r)], (name, mine)
        told = [bool(withdrawn(r)) for r in mine]
        # with them before the commit, then three that end them, then without
        first = told.index(True)
        assert told[first:] == [True] * 3 + [False] * (len(told) - first - 3), told
        assert first >= 1 and len(told) - first - 3 >= 1, told
        ends = mine[first : first + 3]
        gaps = [b["time"] - a["time"] for a, b in zip(ends, ends[1:])]
        assert all(2.9 <= g <= 4.5 for g in gaps), (name, gaps)
        for r in mine:
            before = r["time"] < ends[0]["time"]
            assert ((prefix, 1, 0, INFINITE, 604800) in r["prefixes"]) == before, r
            assert ((route, PRF["medium"], INFINITE) in r["routes"]) == before, r
            assert ((12, "2001:db8::54") in r["rdnss"]) == before, r
            assert ((12, "gone.example.org") in r["dnssl"]) == before, r
            # what stays is in every one of them, also in those that withdraw
            assert (12, "2001:db8::53") in r["rdnss"], r
            assert (12, "Example.com") in r["dnssl"], r
            assert (PREFIX6, 1, 1, 2592000, 604800) in r["prefixes"], r
            assert (r["src"], r["smac"], r["slla"]) == (VLL, VMAC6, VMAC6), r
            assert withdrawn(r) == (gone if r in ends else {}), r
    expect(check_route, h1, H1DEV, route, [])
    expect(check_onlink, h1, H1DEV, prefix, present=False)

    # the same name in another spelling: sent as written, nothing withdrawn
    cap = Capture(leaf1, "leaf1-eth0", underlay=True)
    keep["dns"]["search-domain"] = ["example.COM"]
    for name in LEAVES:
        apply(tgen.gears[name], keep)
    for name in LEAVES:
        wait_sent(tgen.gears[name], 3)
    ras, _ = cap.stop()
    assert not [r for r in ras if withdrawn(r)], ras
    for name in LEAVES:
        assert by_leaf(ras, name)[-1]["dnssl"] == [(12, "example.COM")], ras

    # A route goes to lifetime 0 and stays in the configuration: its own
    # option tells the hosts, three advertisements are counted for it, and
    # no second option for the route rides along.
    for name in LEAVES:
        apply(tgen.gears[name], more)
    expect(check_route, h1, H1DEV, route, [VLL])
    nothing_owed(tgen)
    zero = dict(more)
    zero["route"] = [{"prefix": route, "lifetime": 0}]
    cap = Capture(leaf1, "leaf1-eth0", underlay=True)
    for name in LEAVES:
        apply(tgen.gears[name], zero)
    expect(check_route, h1, H1DEV, route, [])
    nothing_owed(tgen)
    for name in LEAVES:
        wait_sent(tgen.gears[name], 2)
    ras, _ = cap.stop()
    assert check_paced(ras) is None and check_no_repeats(ras) is None
    for name in LEAVES:
        mine = by_leaf(ras, name)
        assert mine[-1]["routes"] == [(route, PRF["medium"], 0)], mine
        assert all(len(r["routes"]) == 1 for r in mine), mine
    for name in LEAVES:
        apply(tgen.gears[name], dict(FAST))
