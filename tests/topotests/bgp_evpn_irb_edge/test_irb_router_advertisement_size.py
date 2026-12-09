#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The size limit of an advertisement.

Topology, fixtures and helpers: irb_router_advertisement_common.py.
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
    expect,
)
from irb_ra_common import (
    Capture,
    INFINITE,
    PRF,
    RouteWatch,
    check_no_repeats,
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
    _tgen,
    apply,
    by_leaf,
    captured_content,
    nothing_owed,
    refused,
    wait_sent,
)

import pytest

pytestmark = pytestmark + [
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    )
]


def test_an_advertisement_has_a_size_limit():
    """What exactly fills 1240 octets is accepted, both leaves send all of
    it and h1 takes the last route. One more route is refused. With the
    sending device at the smallest IPv6 MTU nothing fits behind the full
    advertisement: when one of its routes is replaced, the old one is
    withdrawn in a packet of its own right behind each of the next three
    full ones. The full ones keep their interval, so a route that lasts
    5 seconds never runs out at h1 meanwhile. h1 drops the old route
    although it was valid for ever."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    stays, goes, comes = ("2001:db8:f1%d::/48" % i for i in range(3))

    def routes(last, short=False):
        return [
            {"prefix": stays, "lifetime": 5 if short else "infinite"},
            {"prefix": last, "lifetime": "infinite"},
        ]

    # 24 octets, 37 prefixes with the automatic one (32 each), 2 routes (16 each)
    full = dict(FAST)
    full["prefix"] = [
        {"prefix": "2001:db8:a%02x::/64" % i, "autonomous": "disable"}
        for i in range(36)
    ]
    full["route"] = routes(goes)
    over = dict(full)
    over["route"] = routes(goes) + [{"prefix": comes, "lifetime": "infinite"}]
    refused(leaf1, over, "needs 1256 octets, 1240 fit")

    for name in LEAVES:
        apply(tgen.gears[name], full)
    seen = captured_content(tgen)
    for name in LEAVES:
        got = seen[name]
        assert len(got["prefixes"]) == 37 and len(got["routes"]) == 2, got
        assert got["slla"] == VMAC6, got
    expect(check_route, h1, H1DEV, goes, [VLL])

    mtu = {}
    for name in LEAVES:
        leaf = tgen.gears[name]
        mtu[name] = leaf.cmd_raises("cat /sys/class/net/gw100v6/mtu").strip()
        leaf.cmd_raises("ip link set gw100v6 mtu 1280")
    # only leaf1 serves the short route, so that h1 has it from one sender
    apply(leaf1, dict(full, route=routes(goes, short=True)))
    apply(tgen.gears["leaf2"], dict(FAST))
    nothing_owed(tgen)
    expect(check_route, h1, H1DEV, stays, [VLL])
    watch = RouteWatch(h1, stays.replace("::/48", "::1"))
    cap = Capture(leaf1, "leaf1-eth0", underlay=True)
    apply(leaf1, dict(full, route=routes(comes, short=True)))
    nothing_owed(tgen)
    wait_sent(leaf1, 2)
    ras, _ = cap.stop()
    matched = watch.stop()
    assert check_paced(ras) is None and check_no_repeats(ras) is None
    mine = by_leaf(ras, "leaf1")
    whole = [r for r in mine if not is_withdrawal(r)]
    for r in whole:
        assert len(r["prefixes"]) == 37 and not withdrawn(r), r
        assert sorted(r["routes"]) == [
            (stays, PRF["medium"], 5),
            (comes, PRF["medium"], INFINITE),
        ], r
    # what the configuration has is never later than max-interval
    gaps = [b["time"] - a["time"] for a, b in zip(whole, whole[1:])]
    assert len(gaps) >= 4 and max(gaps) <= 4.5, gaps
    assert len(matched) > 20 and set(matched) == {stays}, matched
    ends = [r for r in mine if is_withdrawal(r)]
    assert len(ends) == 3, mine
    for r in ends:
        assert r["routes"] == [(goes, PRF["medium"], 0)], r
        assert not r["prefixes"], r
        # right behind a full one
        before = mine[mine.index(r) - 1]
        assert mine.index(r) >= 1 and not is_withdrawal(before), mine
        assert r["time"] - before["time"] < 0.5, (before, r)
    expect(check_route, h1, H1DEV, goes, [])
    expect(check_route, h1, H1DEV, comes, [VLL])
    expect(check_route, h1, H1DEV, stays, [VLL])
    # both leaves again, and each has advertised the route that comes
    for name in LEAVES:
        apply(tgen.gears[name], dict(full, route=routes(comes)))
    for name in LEAVES:
        wait_sent(tgen.gears[name], 1)
    nothing_owed(tgen)

    # with room behind the full advertisement the withdrawal rides along
    for name in LEAVES:
        tgen.gears[name].cmd_raises("ip link set gw100v6 mtu %s" % mtu[name])
    assert all(int(m) >= 1296 for m in mtu.values()), mtu
    cap = Capture(leaf1, "leaf1-eth0", underlay=True)
    for name in LEAVES:
        apply(tgen.gears[name], full)
    nothing_owed(tgen)
    ras, _ = cap.stop()
    assert check_paced(ras) is None and check_no_repeats(ras) is None
    for name in LEAVES:
        mine = by_leaf(ras, name)
        told = [r for r in mine if withdrawn(r)]
        assert len(told) == 3 and not [r for r in mine if is_withdrawal(r)], mine
        for r in told:
            assert withdrawn(r) == {"routes": [comes]} and len(r["prefixes"]) == 37, r
    expect(check_route, h1, H1DEV, comes, [])
    for name in LEAVES:
        apply(tgen.gears[name], dict(FAST))
