#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What commits take out while the device is down, and a router that
stops names nothing new.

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
    MODULE,
    ROOT,
    check_vteps,
    edit_ok,
    keep_bgp,
    expect,
    services,
    unique_ip6,
    vpls,
)
from irb_ra_common import (
    Capture,
    check_default_routes,
    check_no_repeats,
    check_onlink,
    check_paced,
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
    ROUTE,
    ROUTE2,
    UNIQUE,
    _tgen,
    apply,
    irb100,
    irb200,
    kernel_ll,
    names,
    onlink,
    routers,
    wait_sent,
)

import pytest

pytestmark = pytestmark + [
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    )
]


def test_what_commits_take_out_while_the_device_is_down():
    """leaf1's SVI is down when commits take its route out, so leaf1
    cannot tell h1, which keeps the route: it is valid for ever. What
    leaf1 owes h1 is what it sent, whatever the commits in between: one
    that changes something else before the route goes, or the route put
    back and taken out again. When the SVI is back leaf1 withdraws the
    route with its first three advertisements. A route that is in the
    configuration again by then is not withdrawn."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    mine, both = kernel_ll("leaf1"), routers(*LEAVES)
    with_route = dict(UNIQUE)
    no_route = dict(UNIQUE)
    del no_route["route"]

    def outage(*commits, owed):
        """The SVI is down while the commits are made, then back. Returns
        leaf1's advertisements h1 hears from then on."""
        expect(check_route, h1, H1DEV, ROUTE, both)
        expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)
        leaf1.cmd_raises("ip link set vlan100 down")
        expect(check_ra_oper, leaf1, 100, "not-bound", oper_device=None)
        for ra in commits:
            apply(leaf1, ra)
        expect(
            check_ra_oper,
            leaf1,
            100,
            "not-bound",
            oper_device=None,
            pending_withdrawals=owed,
        )
        # h1 heard nothing of it
        assert check_route(h1, H1DEV, ROUTE, both) is None
        assert check_default_routes(h1, H1DEV, both) is None

        cap = Capture(h1, H1DEV)
        leaf1.cmd_raises("ip link set vlan100 up")
        leaf1.cmd_raises(
            "ip addr replace %s/64 dev vlan100 nodad" % unique_ip6("leaf1", 100)
        )
        expect(check_ra_oper, leaf1, 100, "sending", oper_device="vlan100", count=60)
        expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)
        wait_sent(leaf1, 2)
        ras, _ = cap.stop()
        assert check_paced(ras) is None and check_no_repeats(ras) is None
        expect(check_routers, h1, H1DEV, both, count=40)
        expect(check_vteps, tgen, count=60)
        return [r for r in ras if r["src"] == mine]

    # a commit that changes something else, then one that takes the route out
    other = {"current-hop-limit": 32}
    ras = outage(dict(with_route, **other), dict(no_route, **other), owed=1)
    assert [withdrawn(r) for r in ras[:3]] == [{"routes": [ROUTE]}] * 3, ras
    assert len(ras) > 3 and not [r for r in ras[3:] if withdrawn(r)], ras
    assert all(r["hop"] == 32 for r in ras), ras
    expect(check_route, h1, H1DEV, ROUTE, routers("leaf2"))
    apply(leaf1, with_route)

    # out, back in and out again
    ras = outage(no_route, with_route, no_route, owed=1)
    assert [withdrawn(r) for r in ras[:3]] == [{"routes": [ROUTE]}] * 3, ras
    expect(check_route, h1, H1DEV, ROUTE, routers("leaf2"))
    apply(leaf1, with_route)

    # out and back in: nothing is owed, nothing is withdrawn
    ras = outage(no_route, with_route, owed=0)
    assert ras and not [r for r in ras if withdrawn(r)], ras
    assert all(r["routes"] == [(ROUTE, 0, 0xFFFFFFFF)] for r in ras), ras
    expect(check_route, h1, H1DEV, ROUTE, both)


def test_a_router_that_stops_names_nothing_new():
    """One commit moves the tenant to another VRF and replaces leaf1's
    on-link prefix and its route. The SVI stays in its VRF, so leaf1's
    router stops. Its final advertisement ends the route h1 has through
    it and withdraws the prefix h1 has, and names neither the new prefix
    nor the new route: h1 never has those. With that leaf1 owes nothing.
    With the tenant back in its VRF it advertises the new ones and
    withdraws nothing."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    mine, both = kernel_ll("leaf1"), routers(*LEAVES)
    old_prefix, new_prefix = "2001:db8:a100::/64", "2001:db8:a200::/64"
    old = dict(UNIQUE, prefix=[onlink(old_prefix)])
    new = dict(UNIQUE, prefix=[onlink(new_prefix)])
    new["route"] = [{"prefix": ROUTE2, "lifetime": "infinite"}]

    def tenant(ra, vrf):
        cfg = services(
            vpls(100, irb100("leaf1", ra)),
            vpls(200, irb200(None)),
        )
        cfg[MODULE]["l3vpn"][0]["vrf"] = vrf
        edit_ok(leaf1, "replace", ROOT, keep_bgp(leaf1, cfg))

    tenant(old, "t10")
    expect(check_onlink, h1, H1DEV, old_prefix)
    expect(check_route, h1, H1DEV, ROUTE, both)
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)

    cap = Capture(h1, H1DEV)
    tenant(new, "t20")
    expect(check_ra_oper, leaf1, 100, "not-bound", oper_device=None)
    expect(check_routers, h1, H1DEV, routers("leaf2"), count=10)
    expect(check_route, h1, H1DEV, ROUTE, routers("leaf2"))
    expect(check_onlink, h1, H1DEV, old_prefix, present=False)
    ras, _ = cap.stop()
    last = [r for r in ras if r["src"] == mine and r["lifetime"] == 0]
    assert len(last) == 1 and is_final(last[0]), ras
    assert last[0]["routes"] == [(ROUTE, 0, 0)], last
    assert last[0]["prefixes"] == [(old_prefix, 1, 0, 0, 0)], last
    assert not names(ras, new_prefix, ROUTE2), ras
    assert check_onlink(h1, H1DEV, new_prefix, present=False) is None
    assert check_route(h1, H1DEV, ROUTE2, []) is None
    # the default route, the route and the prefix ended
    expect(check_ra_oper, leaf1, 100, "not-bound", pending_withdrawals=0)

    cap = Capture(h1, H1DEV)
    tenant(new, "t10")
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="vlan100", count=60)
    expect(check_routers, h1, H1DEV, both, count=40)
    expect(check_route, h1, H1DEV, ROUTE2, [mine])
    expect(check_onlink, h1, H1DEV, new_prefix)
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)
    wait_sent(leaf1, 1)
    ras, _ = cap.stop()
    ras = [r for r in ras if r["src"] == mine]
    assert len(ras) >= 2 and not [r for r in ras if withdrawn(r)], ras
    assert not names(ras, ROUTE, old_prefix), ras

    apply(leaf1, dict(UNIQUE))
    expect(check_route, h1, H1DEV, ROUTE, both)
    expect(check_route, h1, H1DEV, ROUTE2, [])
    expect(check_onlink, h1, H1DEV, new_prefix, present=False)
