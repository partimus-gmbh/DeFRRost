#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A router that moves to another bridge domain, and a bridge domain
that moves.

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
    ROOT,
    any_mac,
    check_vteps,
    edit_ok,
    keep_bgp,
    eui64_ll,
    expect,
    services,
    vip6,
    vpls,
)
from irb_ra_common import (
    Capture,
    check_no_repeats,
    check_onlink,
    check_paced,
    check_ra_oper,
    check_route,
    check_routers,
    default_routers,
    is_final,
    withdrawn,
)
from irb_router_advertisement_source_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module_unique as setup_module,
    teardown_module,
    H1DEV,
    H2DEV,
    ROUTE,
    ROUTE2,
    UNIQUE,
    _tgen,
    apply,
    irb100,
    kernel_ll,
    names,
    nd,
    onlink,
    router_lifetimes,
    routers,
    wait_sent,
)

import pytest

pytestmark = pytestmark + [
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    )
]


# runs on a classic bgpd, with the files under classic/
CLASSIC_BGPD = True


def test_a_router_that_moves_to_another_bridge_domain():
    """One commit on leaf1 swaps the VNIs of the two bridge domains and
    replaces bd100's on-link prefix and its route: the router of bd100
    moves from vlan100, where h1 is, to vlan200, where h2 is, and both
    SVIs stay up. On the old link the final advertisement ends the route
    and withdraws the old prefix, and h1 never hears of the new prefix or
    the new route. On the new link h2 gets the new router, prefix and
    route, and never hears of the old ones, also not that they ended. The
    way back does the same in the other direction."""
    tgen = _tgen()
    h1, h2, leaf1 = (tgen.gears[n] for n in ("h1", "h2", "leaf1"))
    here, there = kernel_ll("leaf1"), eui64_ll(any_mac(200))
    both = routers(*LEAVES)
    old_prefix, new_prefix = "2001:db8:a100::/64", "2001:db8:a200::/64"
    listed = dict(UNIQUE, **{"auto-prefixes": "disable"})
    old = dict(listed, prefix=[onlink(old_prefix)])
    new = dict(listed, prefix=[onlink(new_prefix)])
    new["route"] = [{"prefix": ROUTE2, "lifetime": "infinite"}]

    apply(leaf1, old)
    expect(check_onlink, h1, H1DEV, old_prefix)
    expect(check_route, h1, H1DEV, ROUTE, both)
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)
    assert default_routers(h2, H2DEV) == []

    cap1, cap2 = Capture(h1, H1DEV), Capture(h2, H2DEV)
    bd100, bd200 = vpls(100, irb100("leaf1", new)), vpls(200)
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
        oper_source_mac=any_mac(200),
        # what the hosts of vlan100 hold is no longer this router's to end
        pending_withdrawals=0,
        count=60,
    )
    expect(check_routers, h2, H2DEV, {there: any_mac(200)}, count=40)
    expect(check_route, h2, H2DEV, ROUTE2, [there])
    expect(check_onlink, h2, H2DEV, new_prefix)
    expect(check_routers, h1, H1DEV, routers("leaf2"), count=10)
    expect(check_route, h1, H1DEV, ROUTE, routers("leaf2"))
    expect(check_onlink, h1, H1DEV, old_prefix, present=False)
    wait_sent(leaf1, 2)
    ras1, _ = cap1.stop()
    ras2, _ = cap2.stop()
    assert check_paced(ras1) is None and check_paced(ras2) is None
    assert check_no_repeats(ras1) is None and check_no_repeats(ras2) is None

    # the old link: one final advertisement, nothing of the new content
    last = [r for r in ras1 if r["src"] == here and r["lifetime"] == 0]
    assert len(last) == 1 and is_final(last[0]), ras1
    assert last[0]["routes"] == [(ROUTE, 0, 0)], last
    assert last[0]["prefixes"] == [(old_prefix, 1, 0, 0, 0)], last
    assert not names(ras1, new_prefix, ROUTE2), ras1
    assert not [r for r in ras1 if r["src"] == there], ras1
    assert check_onlink(h1, H1DEV, new_prefix, present=False) is None
    assert check_route(h1, H1DEV, ROUTE2, []) is None
    # the new link: the new content, nothing of the old one in any form
    mine = [r for r in ras2 if r["src"] == there]
    assert mine and not names(ras2, old_prefix, ROUTE), ras2
    for r in mine:
        assert r["prefixes"] == [(new_prefix, 1, 0, 0xFFFFFFFF, 604800)], r
        assert r["routes"] == [(ROUTE2, 0, 0xFFFFFFFF)], r
        assert not withdrawn(r), r
    assert check_onlink(h2, H2DEV, old_prefix, present=False) is None
    assert check_route(h2, H2DEV, ROUTE, []) is None

    # and back
    cap1, cap2 = Capture(h1, H1DEV), Capture(h2, H2DEV)
    apply(leaf1, old)
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="vlan100", count=60)
    expect(check_routers, h1, H1DEV, both, count=40)
    expect(check_route, h1, H1DEV, ROUTE, both)
    expect(check_onlink, h1, H1DEV, old_prefix)
    expect(
        lambda: None if default_routers(h2, H2DEV) == [] else default_routers(h2, H2DEV)
    )
    expect(check_route, h2, H2DEV, ROUTE2, [])
    expect(check_onlink, h2, H2DEV, new_prefix, present=False)
    wait_sent(leaf1, 2)
    ras1, _ = cap1.stop()
    ras2, _ = cap2.stop()
    last = [r for r in ras2 if r["src"] == there and r["lifetime"] == 0]
    assert len(last) == 1 and is_final(last[0]), ras2
    assert last[0]["routes"] == [(ROUTE2, 0, 0)], last
    assert last[0]["prefixes"] == [(new_prefix, 1, 0, 0, 0)], last
    assert not names(ras2, old_prefix, ROUTE), ras2
    assert not names(ras1, new_prefix, ROUTE2), ras1

    apply(leaf1, dict(UNIQUE))
    expect(check_route, h1, H1DEV, ROUTE, both)
    expect(check_onlink, h1, H1DEV, old_prefix, present=False)


def test_a_bridge_domain_that_moves_gives_its_svi_back():
    """'ipv6 nd' is configured on both SVIs of leaf1 and rests on vlan100,
    where the IRB's router is. vlan200 is down when one commit swaps the
    VNIs. bd100's SVI is vlan200 now, which cannot send, so the IRB reads
    not-bound. vlan100 is no longer its link: the interface advertises
    there at once and h1 has its router. When vlan200 comes up it is the
    IRB's from the first moment: h2 never hears the interface's
    lifetime."""
    tgen = _tgen()
    h1, h2, leaf1 = (tgen.gears[n] for n in ("h1", "h2", "leaf1"))
    here, both = kernel_ll("leaf1"), routers(*LEAVES)

    apply(leaf1, dict(UNIQUE))
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="vlan100", count=40)
    expect(check_routers, h1, H1DEV, both, count=40)
    nd(leaf1, "vlan100", 77)
    nd(leaf1, "vlan200", 78)
    leaf1.cmd_raises("ip link set vlan200 down")

    cap = Capture(h1, H1DEV)
    bd100, bd200 = vpls(100, irb100("leaf1", dict(UNIQUE))), vpls(200)
    bd100["domain"][0]["evpn"]["vni"] = 200
    bd200["domain"][0]["evpn"]["vni"] = 100
    edit_ok(leaf1, "replace", ROOT, keep_bgp(leaf1, services(bd100, bd200)))
    expect(check_ra_oper, leaf1, 100, "not-bound", oper_device=None)
    expect(
        lambda: None
        if [t for t in router_lifetimes(h1, H1DEV, here) if t and t <= 77]
        else "h1 default route through leaf1: %s" % router_lifetimes(h1, H1DEV, here),
        count=20,
    )
    ras, _ = cap.stop()
    ras = [r for r in ras if r["src"] == here]
    # the IRB's goodbye, then the interface's own
    last = [r for r in ras if is_final(r)]
    assert len(last) == 1, ras
    after = [r for r in ras if r["time"] > last[0]["time"]]
    assert after and all(r["lifetime"] == 77 for r in after), ras

    cap = Capture(h2, H2DEV)
    leaf1.cmd_raises("ip link set vlan200 up")
    leaf1.cmd_raises("ip addr replace %s/64 dev vlan200 nodad" % vip6(200))
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="vlan200", count=60)
    wait_sent(leaf1, 3)
    ras, _ = cap.stop()
    assert ras and not [r for r in ras if r["lifetime"] == 78], ras

    nd(leaf1, "vlan200", None)
    apply(leaf1, dict(UNIQUE))
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="vlan100", count=60)
    nd(leaf1, "vlan100", None)
    expect(check_routers, h1, H1DEV, both, count=40)
    expect(check_route, h1, H1DEV, ROUTE, both)
    expect(
        lambda: None if default_routers(h2, H2DEV) == [] else default_routers(h2, H2DEV)
    )
    expect(check_vteps, tgen, count=60)
