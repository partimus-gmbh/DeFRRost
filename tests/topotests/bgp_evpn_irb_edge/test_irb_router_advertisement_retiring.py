#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
More to drop than one packet holds, and the shared router retired.

Topology, fixtures and helpers: irb_router_advertisement_common.py.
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
    VLL,
    VMAC6,
    expect,
)
from irb_ra_common import (
    Capture,
    PRF,
    check_default_routes,
    check_no_repeats,
    check_paced,
    check_ra_oper,
    check_route,
    check_routers,
    default_routers,
    is_withdrawal,
    ra_oper,
    withdrawn,
)
from irb_router_advertisement_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module_sending as setup_module,
    teardown_module,
    FAST,
    H1DEV,
    ROUTER,
    _tgen,
    apply,
    by_leaf,
    nothing_owed,
    wait_sent,
    wait_sent_to_all,
)

import pytest

pytestmark = pytestmark + [
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    )
]


# runs on a classic bgpd, with the files under classic/
CLASSIC_BGPD = True


def test_more_to_drop_than_one_packet_holds():
    """leaf1's device has the smallest IPv6 MTU and its advertisement is
    full: 36 listed prefixes, each on-link and a source of addresses. A
    commit replaces them by 36 others. h1 is to drop 72 things of 32
    octets, and 38 fit one packet: each of the next three advertisements
    is the full one with two packets right behind it that name every old
    prefix both ways. Then leaf1 owes nothing and h1 has none of them
    on-link."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    old, new = (["2001:db8:%s%02x::/64" % (c, i) for i in range(36)] for c in "cd")

    def listed(prefixes):
        # 24 octets, 37 prefixes with the automatic one (32 each), 2 routes (16 each)
        ra = dict(FAST, prefix=[{"prefix": p} for p in prefixes])
        ra["route"] = [
            {"prefix": "2001:db8:f3%d::/48" % i, "lifetime": "infinite"}
            for i in range(2)
        ]
        return ra

    def onlink_of(prefixes):
        out = json.loads(h1.cmd_raises("ip -6 -j route show dev %s" % H1DEV))
        got = {r["dst"] for r in out if "gateway" not in r and "nexthops" not in r}
        return got & set(prefixes)

    def has(prefixes, want):
        got = onlink_of(prefixes)
        return None if got == set(want) else "h1 on-link: %s" % sorted(got)

    mtu = leaf1.cmd_raises("cat /sys/class/net/gw100v6/mtu").strip()
    leaf1.cmd_raises("ip link set gw100v6 mtu 1280")
    apply(leaf1, listed(old))
    expect(has, old, old)
    nothing_owed(tgen)

    cap = Capture(leaf1, "leaf1-eth0", underlay=True)
    before = ra_oper(leaf1, 100)
    apply(leaf1, listed(new))
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=72)
    nothing_owed(tgen)
    wait_sent(leaf1, 1)
    # an advertisement of three packets is one advertisement to all nodes
    after = ra_oper(leaf1, 100)
    packets = after["sent"] - before["sent"]
    assert packets - (after["sent-to-all-nodes"] - before["sent-to-all-nodes"]) == 6
    ras, _ = cap.stop()
    assert check_paced(ras) is None and check_no_repeats(ras) is None
    mine = by_leaf(ras, "leaf1")
    whole = [r for r in mine if not is_withdrawal(r)]
    assert all(len(r["prefixes"]) == 37 and not withdrawn(r) for r in whole), whole
    want = sorted([(p, 1, 0, 0, 0) for p in old] + [(p, 0, 1, 0, 0) for p in old])
    turns = []
    for r in mine:
        if is_withdrawal(r):
            assert turns and r["time"] - turns[-1][0]["time"] < 0.5, mine
            turns[-1].append(r)
        else:
            turns.append([r])
    told = [t for t in turns if len(t) > 1]
    assert len(told) == 3, [len(t) for t in turns]
    for turn in told:
        assert [len(r["prefixes"]) for r in turn] == [37, 38, 34], turn
        assert sorted(p for r in turn[1:] for p in r["prefixes"]) == want, turn
        assert all(r["slla"] == VMAC6 for r in turn), turn
    expect(has, old, [])
    assert onlink_of(new) == set(new)

    leaf1.cmd_raises("ip link set gw100v6 mtu %s" % mtu)
    apply(leaf1, dict(FAST))
    nothing_owed(tgen)
    h1.run("ip -6 addr flush dev %s scope global deprecated" % H1DEV)


def test_retiring_the_shared_router():
    """h1 has its default route and a route that never runs out through
    the shared router. The way the guide retires it: every leaf sets
    router-lifetime 0 and the route's lifetime to 0, and keeps both in
    the configuration. Once each leaf has sent three more advertisements
    to all nodes, h1 has neither route. Then the advertisements are switched off, nobody
    says goodbye, and h1 still has neither. One leaf that stops alone
    before that says nothing, and h1 keeps both."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    route = "2001:db8:f20::/48"
    serving = dict(FAST)
    serving["router-lifetime"] = 9000
    serving["route"] = [{"prefix": route, "lifetime": "infinite"}]
    for name in LEAVES:
        apply(tgen.gears[name], serving)
    expect(check_routers, h1, H1DEV, ROUTER, count=40)
    expect(check_route, h1, H1DEV, route, [VLL])
    nothing_owed(tgen)

    # one node alone leaves in silence: h1 keeps both routes
    cap = Capture(h1, H1DEV)
    apply(leaf1, dict(serving, **{"admin-state": "disable"}))
    expect(check_ra_oper, leaf1, 100, "disabled", oper_device=None)
    wait_sent(tgen.gears["leaf2"], 2)
    ras, _ = cap.stop()
    assert ras and not [r for r in ras if r["lifetime"] == 0 or withdrawn(r)], ras
    assert check_default_routes(h1, H1DEV, ROUTER) is None
    assert check_route(h1, H1DEV, route, [VLL]) is None
    apply(leaf1, serving)
    nothing_owed(tgen)

    cap = Capture(leaf1, "leaf1-eth0", underlay=True)
    retired = dict(FAST, route=[{"prefix": route, "lifetime": 0}])
    retired["router-lifetime"] = 0
    for name in LEAVES:
        apply(tgen.gears[name], retired)
    # what the guide waits for: three more advertisements to all nodes of
    # every node that sends
    for name in LEAVES:
        expect(check_ra_oper, tgen.gears[name], 100, "sending")
        wait_sent_to_all(tgen.gears[name], 3)
    assert default_routers(h1, H1DEV) == []
    assert check_route(h1, H1DEV, route, []) is None
    ras, _ = cap.stop()
    assert check_paced(ras) is None and check_no_repeats(ras) is None
    for name in LEAVES:
        # the default route by the header, the route by its own option
        told = [r for r in by_leaf(ras, name) if r["lifetime"] == 0]
        assert len(told) >= 3, (name, ras)
        assert all(r["routes"] == [(route, PRF["medium"], 0)] for r in told), told
    nothing_owed(tgen)

    cap = Capture(h1, H1DEV)
    off = dict(retired)
    off["admin-state"] = "disable"
    for name in LEAVES:
        apply(tgen.gears[name], off)
    for name in LEAVES:
        expect(check_ra_oper, tgen.gears[name], 100, "disabled", oper_device=None)
    ras, _ = cap.stop()
    finals = [r for r in ras if r["slla"] is None]
    assert not finals, ras
    assert default_routers(h1, H1DEV) == []
    assert check_route(h1, H1DEV, route, []) is None
    for name in LEAVES:
        apply(tgen.gears[name], dict(FAST))
    expect(check_routers, h1, H1DEV, ROUTER, count=40)
