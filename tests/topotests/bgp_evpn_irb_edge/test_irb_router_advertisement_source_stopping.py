#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A router that stops with much to drop or while it was down, and a
prefix back in the configuration.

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
    check_vteps,
    expect,
)
from irb_ra_common import (
    Capture,
    check_default_routes,
    check_no_repeats,
    check_onlink,
    check_ra_oper,
    check_route,
    check_routers,
    is_final,
    withdrawn,
)
from irb_router_advertisement_source_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module_unique as setup_module,
    teardown_module,
    H1DEV,
    LASTING,
    PREFIX100,
    ROUTE,
    UNIQUE,
    _tgen,
    apply,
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


def test_a_router_stops_with_more_to_drop_than_one_packet_holds():
    """leaf1 advertises 30 prefixes, each on-link and a source of
    addresses. One commit takes them all out and switches the router off:
    h1 is to drop the default route and 60 things more, 32 octets each,
    and 45 fit one packet. The final advertisement takes two packets and
    names every prefix both ways, and leaf1 owes nothing after it. h1 has
    none of the prefixes on-link, and the prefix that is still in the
    configuration stays."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    mine = kernel_ll("leaf1")
    prefixes = ["2001:db8:b%02x::/64" % i for i in range(30)]

    def onlink_now():
        out = json.loads(h1.cmd_raises("ip -6 -j route show dev %s" % H1DEV))
        return {r["dst"] for r in out if "gateway" not in r and "nexthops" not in r}

    def has(want):
        got = onlink_now() & set(prefixes)
        return None if got == set(want) else "h1 on-link: %s" % sorted(got)

    many = dict(LASTING, source={"unique": [None]})
    apply(leaf1, dict(many, prefix=[{"prefix": p} for p in prefixes]))
    expect(has, prefixes)
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)

    cap = Capture(h1, H1DEV)
    apply(leaf1, dict(many, **{"admin-state": "disable"}))
    expect(
        check_ra_oper, leaf1, 100, "disabled", oper_device=None, pending_withdrawals=0
    )
    expect(has, [])
    assert PREFIX100 in onlink_now()
    expect(check_routers, h1, H1DEV, routers("leaf2"), count=10)
    ras, _ = cap.stop()
    assert check_no_repeats(ras) is None
    last = [r for r in ras if r["src"] == mine and is_final(r)]
    assert len(last) == 2, last
    assert [len(r["prefixes"]) for r in last] == [45, 15], last
    ended = [p for r in last for p in r["prefixes"]]
    want = [(p, 1, 0, 0, 0) for p in prefixes] + [(p, 0, 1, 0, 0) for p in prefixes]
    assert sorted(ended) == sorted(want), ended
    assert last[1]["time"] - last[0]["time"] < 1, last
    h1.run("ip -6 addr flush dev %s scope global deprecated" % H1DEV)

    apply(leaf1, dict(UNIQUE))
    expect(check_route, h1, H1DEV, ROUTE, routers(*LEAVES))


def test_a_router_stopped_while_it_was_down_says_nothing_later():
    """leaf1's SVI is down when a commit switches its router off. Nothing
    reaches h1 then, and leaf1 says nothing when the SVI is back either: a
    node speaks to hosts only while it advertises on their link. h1 keeps
    the router and the route. leaf1 still knows what h1 holds: switched on
    again without the route it goes on as the router it was, with no
    goodbye, and withdraws the route."""
    tgen = _tgen()
    h1, leaf1, leaf2 = (tgen.gears[n] for n in ("h1", "leaf1", "leaf2"))
    mine, both = kernel_ll("leaf1"), routers(*LEAVES)
    no_route = dict(UNIQUE)
    del no_route["route"]

    expect(check_routers, h1, H1DEV, both, count=40)
    expect(check_route, h1, H1DEV, ROUTE, both)
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)
    leaf1.cmd_raises("ip link set vlan100 down")
    expect(check_ra_oper, leaf1, 100, "not-bound", oper_device=None)
    apply(leaf1, dict(UNIQUE, **{"admin-state": "disable"}))

    cap = Capture(h1, H1DEV)
    svi_back(leaf1)
    expect(check_ra_oper, leaf1, 100, "disabled", oper_device=None)
    expect(check_vteps, tgen, count=60)
    wait_sent(leaf2, 2)
    ras, _ = cap.stop()
    assert not [r for r in ras if r["src"] == mine], ras
    assert check_default_routes(h1, H1DEV, both) is None
    assert check_route(h1, H1DEV, ROUTE, both) is None

    cap = Capture(h1, H1DEV)
    apply(leaf1, no_route)
    expect(check_route, h1, H1DEV, ROUTE, routers("leaf2"))
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)
    ras, _ = cap.stop()
    ras = [r for r in ras if r["src"] == mine]
    assert not [r for r in ras if is_final(r)], ras
    told = [withdrawn(r) for r in ras if withdrawn(r)]
    assert told == [{"routes": [ROUTE]}] * 3, ras
    apply(leaf1, dict(UNIQUE))
    expect(check_route, h1, H1DEV, ROUTE, both)


def test_a_prefix_back_in_the_configuration_is_not_withdrawn():
    """leaf1's SVI is down when a commit takes an on-link prefix out, and
    a second one puts it back and switches the router off. leaf1 owes
    nothing for the prefix any more, and says nothing when the SVI is
    back: h1 keeps it. leaf1 still knows that h1 has it: switched on again
    without the prefix, it withdraws it."""
    tgen = _tgen()
    h1, leaf1, leaf2 = (tgen.gears[n] for n in ("h1", "leaf1", "leaf2"))
    mine, both = kernel_ll("leaf1"), routers(*LEAVES)
    prefix = "2001:db8:a400::/64"
    with_prefix = dict(UNIQUE, prefix=[onlink(prefix)])

    apply(leaf1, with_prefix)
    expect(check_onlink, h1, H1DEV, prefix)
    expect(check_route, h1, H1DEV, ROUTE, both)
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)
    leaf1.cmd_raises("ip link set vlan100 down")
    expect(check_ra_oper, leaf1, 100, "not-bound", oper_device=None)
    apply(leaf1, dict(UNIQUE))
    expect(check_ra_oper, leaf1, 100, "not-bound", pending_withdrawals=1)
    apply(leaf1, dict(with_prefix, **{"admin-state": "disable"}))
    expect(check_ra_oper, leaf1, 100, "disabled", pending_withdrawals=0)

    cap = Capture(h1, H1DEV)
    svi_back(leaf1)
    expect(check_vteps, tgen, count=60)
    wait_sent(leaf2, 2)
    ras, _ = cap.stop()
    assert not [r for r in ras if r["src"] == mine], ras
    assert check_onlink(h1, H1DEV, prefix) is None
    assert check_route(h1, H1DEV, ROUTE, both) is None

    cap = Capture(h1, H1DEV)
    apply(leaf1, dict(UNIQUE))
    expect(check_onlink, h1, H1DEV, prefix, present=False)
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)
    expect(check_route, h1, H1DEV, ROUTE, both)
    ras, _ = cap.stop()
    told = [withdrawn(r) for r in ras if r["src"] == mine and withdrawn(r)]
    assert told == [{"prefixes": [(prefix, 1, 0)]}] * 3, ras
