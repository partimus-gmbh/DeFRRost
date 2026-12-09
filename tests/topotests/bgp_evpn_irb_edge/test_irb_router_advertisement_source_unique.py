#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Source unique: one router per node, that says when it stops, leaves
with its address and follows a commit.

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
    addr,
    check_vteps,
    config,
    expect,
    unique_ip6,
    unique_mac,
)
from irb_ra_common import (
    Capture,
    check_no_repeats,
    check_onlink,
    check_paced,
    check_ra_oper,
    check_route,
    check_routers,
    is_final,
    ra_oper,
    ra_sent,
    withdrawn,
)
from lib.common_config import (
    start_router_daemons,
)
from irb_router_advertisement_source_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module,
    teardown_module,
    H1DEV,
    PREFIX100,
    ROUTE,
    ROUTE2,
    UNIQUE,
    _tgen,
    apply,
    kernel_ll,
    names,
    onlink,
    routers,
    stop_zebra,
    wait_sent,
)

import pytest

pytestmark = pytestmark + [
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    )
]


def test_unique_source_one_router_per_node():
    """With source unique each leaf sends from vlan100, its unique MAC and
    the link-local the kernel gave the SVI. h1 has two default routers and
    the advertised route through each."""
    tgen = _tgen()
    h1 = tgen.gears["h1"]
    for name in LEAVES:
        apply(tgen.gears[name], dict(UNIQUE))
    for name in LEAVES:
        expect(
            check_ra_oper,
            tgen.gears[name],
            100,
            "sending",
            oper_device="vlan100",
            oper_source_address=kernel_ll(name),
            oper_source_mac=unique_mac(name, 100),
        )
    expect(check_routers, h1, H1DEV, routers(*LEAVES), count=40)
    expect(check_route, h1, H1DEV, ROUTE, routers(*LEAVES))


def test_unique_router_says_when_it_stops():
    """leaf1 stops being a router by admin-state disable, by the removal
    of the configuration, by zebra stopping and by 'shutdown' on its
    interface. Each time it sends a final advertisement from its
    link-local, with router lifetime 0, medium preference, its route at
    lifetime 0 and nothing else. h1 drops that router and the route
    through it at once, although both were good for hours or for ever,
    and keeps leaf2's and the on-link prefix."""
    tgen = _tgen()
    h1, leaf1, leaf2 = (tgen.gears[n] for n in ("h1", "leaf1", "leaf2"))
    on = dict(UNIQUE)
    off = dict(on, **{"admin-state": "disable"})

    def stops(how):
        expect(check_routers, h1, H1DEV, routers(*LEAVES), count=40)
        expect(check_route, h1, H1DEV, ROUTE, routers(*LEAVES))
        cap = Capture(h1, H1DEV)
        how()
        expect(check_routers, h1, H1DEV, routers("leaf2"), count=10)
        expect(check_route, h1, H1DEV, ROUTE, routers("leaf2"), count=10)
        ras, _ = cap.stop()
        final = [r for r in ras if r["lifetime"] == 0]
        assert final, ras
        for r in final:
            assert (r["src"], r["smac"]) == (
                kernel_ll("leaf1"),
                unique_mac("leaf1", 100),
            ), r
            # RFC 4191: no preference with lifetime 0
            assert r["prf"] == 0, r
            assert r["routes"] == [(ROUTE, 0, 0)], r
            # nothing else: the prefix belongs to the link, leaf2 still routes it
            assert is_final(r) and not r["prefixes"] and r["mtu"] is None, r
            assert (r["hop"], r["reachable"], r["retrans"]) == (0, 0, 0), r
        expect(check_onlink, h1, H1DEV, PREFIX100)
        # leaf2 goes on, h1 keeps it
        wait_sent(leaf2, 2)
        expect(check_routers, h1, H1DEV, routers("leaf2"))

    stops(lambda: apply(leaf1, off))
    expect(check_ra_oper, leaf1, 100, "disabled", oper_device=None)
    apply(leaf1, on)

    stops(lambda: apply(leaf1, None))
    assert ra_oper(leaf1, 100) == {}
    apply(leaf1, on)

    stops(lambda: stop_zebra(leaf1))
    start_router_daemons(tgen, "leaf1", ["zebra"])
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="vlan100", count=60)
    expect(check_vteps, tgen, count=60)

    # 'shutdown' on the interface: zebra takes the link down itself and the
    # router says goodbye before it does
    own = "configure terminal\ninterface vlan100 vrf t10\n"
    stops(lambda: config(leaf1, own + "shutdown\n"))
    expect(check_ra_oper, leaf1, 100, "not-bound", oper_device=None)
    config(leaf1, own + "no shutdown\n")
    # the kernel dropped the global address with the link
    leaf1.cmd_raises(
        "ip addr replace %s/64 dev vlan100 nodad" % unique_ip6("leaf1", 100)
    )
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="vlan100", count=60)
    expect(check_vteps, tgen, count=60)
    expect(check_routers, h1, H1DEV, routers(*LEAVES), count=40)


def test_unique_router_leaves_with_its_address():
    """leaf2's link-local is taken off vlan100: the router at that address
    is gone, leaf2 tells the hosts from the address it no longer has, and
    reads no-source-address. With the address back it sends again."""
    tgen = _tgen()
    h1, leaf2 = tgen.gears["h1"], tgen.gears["leaf2"]
    ll = kernel_ll("leaf2")
    expect(check_routers, h1, H1DEV, routers(*LEAVES), count=40)

    expect(check_route, h1, H1DEV, ROUTE, routers(*LEAVES))

    sent = ra_sent(leaf2, 100)
    cap = Capture(h1, H1DEV)
    addr(leaf2, "vlan100", ll + "/64", add=False)
    expect(check_routers, h1, H1DEV, routers("leaf1"), count=10)
    # the route through the departed address goes with it
    expect(check_route, h1, H1DEV, ROUTE, routers("leaf1"), count=10)
    expect(
        check_ra_oper,
        leaf2,
        100,
        "no-source-address",
        "vlan100 has no link-local",
        oper_device=None,
    )
    ras, _ = cap.stop()
    final = [r for r in ras if r["lifetime"] == 0]
    assert len(final) == 3 and all(r["src"] == ll for r in final), ras
    assert all(r["routes"] == [(ROUTE, 0, 0)] for r in final), final
    # the IRB counts them like every other advertisement it sent
    assert ra_sent(leaf2, 100) - sent >= len([r for r in ras if r["src"] == ll])

    addr(leaf2, "vlan100", ll + "/64")
    expect(check_ra_oper, leaf2, 100, "sending", oper_source_address=ll)
    expect(check_routers, h1, H1DEV, routers(*LEAVES), count=40)
    expect(check_route, h1, H1DEV, ROUTE, routers(*LEAVES))


def test_unique_router_and_what_a_commit_changes():
    """A commit takes leaf1's route out: h1 drops the route through leaf1
    and keeps leaf1 as a router. Another commit gives leaf1 another source
    address and another route, and takes out an on-link prefix and a DNS
    server, all at once. The router at the old address leaves: its final
    advertisement ends the route h1 has through it and withdraws the
    prefix and the server the commit took out, and names nothing of what
    the new router has. With that nothing is owed any more: the new router
    withdraws nothing. h1 has the new route through the new address only,
    no on-link route for the prefix that went and still one for the
    prefix that stays."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    # an address above the kernel's, so that link-local auto stays with that
    old, new = kernel_ll("leaf1"), "fe80::f00:0:0:11"
    both = routers(*LEAVES)

    no_route = dict(UNIQUE)
    del no_route["route"]
    apply(leaf1, no_route)
    expect(check_route, h1, H1DEV, ROUTE, routers("leaf2"), count=10)
    expect(check_routers, h1, H1DEV, both)

    # leaf1 alone advertises two more prefixes and two DNS servers
    stays, goes = "2001:db8:77::/64", "2001:db8:78::/64"
    rich = dict(UNIQUE)
    rich["prefix"] = [onlink(stays), onlink(goes)]
    rich["dns"] = {"server": ["2001:db8::53", "2001:db8::54"]}
    apply(leaf1, rich)
    expect(check_route, h1, H1DEV, ROUTE, both)
    expect(check_onlink, h1, H1DEV, stays)
    expect(check_onlink, h1, H1DEV, goes)
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)

    addr(leaf1, "vlan100", new + "/64")
    moved = dict(rich)
    moved["route"] = [{"prefix": ROUTE2, "lifetime": "infinite"}]
    moved["prefix"] = [onlink(stays)]
    moved["dns"] = {"server": ["2001:db8::53"]}
    cap = Capture(h1, H1DEV)
    apply(leaf1, moved, unique_link_local=new)
    expect(check_ra_oper, leaf1, 100, "sending", oper_source_address=new)
    want = {new: unique_mac("leaf1", 100)}
    want.update(routers("leaf2"))
    expect(check_routers, h1, H1DEV, want, count=10)
    expect(check_route, h1, H1DEV, ROUTE, routers("leaf2"), count=10)
    expect(check_route, h1, H1DEV, ROUTE2, [new])
    expect(check_onlink, h1, H1DEV, goes, present=False)
    expect(check_onlink, h1, H1DEV, stays)
    expect(check_ra_oper, leaf1, 100, "sending", pending_withdrawals=0, count=40)
    wait_sent(leaf1, 1)
    ras, _ = cap.stop()
    assert check_paced(ras) is None and check_no_repeats(ras) is None

    # the one final advertisement of the router at the old address
    last = [r for r in ras if r["src"] == old and r["lifetime"] == 0]
    assert len(last) == 1 and is_final(last[0]), last
    assert last[0]["routes"] == [(ROUTE, 0, 0)], last
    assert last[0]["prefixes"] == [(goes, 1, 0, 0, 0)], last
    assert last[0]["rdnss"] == [(0, "2001:db8::54")], last
    # the router at the new address has nothing left to withdraw
    mine = [r for r in ras if r["src"] == new]
    assert len(mine) >= 2 and not [r for r in mine if withdrawn(r)], mine
    assert not names(mine, ROUTE, goes), mine
    for r in mine:
        assert (stays, 1, 0, 0xFFFFFFFF, 604800) in r["prefixes"], r
        assert r["routes"] == [(ROUTE2, 0, 0xFFFFFFFF)], r
        assert (12, "2001:db8::53") in r["rdnss"], r
    # from the final one on no advertisement names the prefix that went as valid
    later = [r for r in ras if r["time"] >= last[0]["time"]]
    assert not [r for r in later for p in r["prefixes"] if p[0] == goes and p[3]], later

    # and back the same way
    apply(leaf1, dict(UNIQUE))
    expect(check_ra_oper, leaf1, 100, "sending", oper_source_address=old)
    addr(leaf1, "vlan100", new + "/64", add=False)
    expect(check_routers, h1, H1DEV, both, count=40)
    expect(check_route, h1, H1DEV, ROUTE, both)
    expect(check_route, h1, H1DEV, ROUTE2, [])
    expect(check_onlink, h1, H1DEV, stays, present=False)
