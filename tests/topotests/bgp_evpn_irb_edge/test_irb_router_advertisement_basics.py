#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
No advertisement without configuration, the commit checks, the router
of the anycast set, the defaults, the default router flag and the
answer to a solicitation.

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
    check_type2,
    expect,
    host_mac,
    unique_ip6,
    vip6,
)
from irb_ra_common import (
    Capture,
    PRF,
    check_ra_oper,
    check_ra_quiet,
    check_ra_sent,
    check_routers,
    check_slaac,
    content,
    default_routers,
    link_local,
    ra_oper,
    ra_sent,
    solicit,
)
from irb_router_advertisement_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module,
    teardown_module,
    FAST,
    H1DEV,
    PREFIX6,
    ROUTER,
    _tgen,
    apply,
    by_leaf,
    ping6,
    refused,
    wait_sent,
)

import pytest

pytestmark = pytestmark + [
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    )
]


def test_no_advertisement_without_configuration():
    """An IRB without router-advertisement sends none: h1 has no default
    router, and the IRB has no operational router-advertisement leaves."""
    tgen = _tgen()
    h1, spine = tgen.gears["h1"], tgen.gears["spine"]
    for name in LEAVES:
        apply(tgen.gears[name], None)
    for name in LEAVES:
        expect(
            check_type2,
            spine,
            tgen.gears[name],
            100,
            [(VMAC6, vip6(100)), (VMAC6, VLL)],
            must=("Router Flag",),
            only_macs=(VMAC6,),
        )
    # h1 asks for a router and nobody answers, while the gateway is there
    cap = Capture(h1, H1DEV)
    solicit(h1, H1DEV, host_mac(h1))
    expect(ping6, h1, "%s%%%s" % (VLL, H1DEV), count=40)
    ras, rss = cap.stop()
    assert len(rss) == 1 and not ras, (rss, ras)
    assert default_routers(h1, H1DEV) == []
    for name in LEAVES:
        assert ra_oper(tgen.gears[name], 100) == {}


def test_commit_checks():
    "Commits the model refuses, each with its reason, and nothing changes."
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]

    # a router that advertises itself must be flagged as one in its routes
    for flag in (None, "disable"):
        refused(
            leaf1, dict(FAST), "needs 'advertise-router-flag enable'", router_flag=flag
        )
    # RFC 4861 6.2.1
    refused(leaf1, {"max-interval": 4, "min-interval": 4}, "at most 0.75 times")
    refused(leaf1, {"min-interval": 451}, "at most 0.75 times")
    refused(
        leaf1, {"max-interval": 100, "router-lifetime": 99}, "at least max-interval"
    )
    refused(leaf1, {"router-lifetime": 599}, "at least max-interval")
    # hosts ignore a prefix that is preferred for longer than it is valid
    for lifetimes in (
        {"valid-lifetime": 100, "preferred-lifetime": 101},
        {"valid-lifetime": 100},
        {"preferred-lifetime": 2592001},
        {"valid-lifetime": 100, "preferred-lifetime": "infinite"},
        {"preferred-lifetime": "infinite"},
        {"valid-lifetime": 604799},
    ):
        prefix = dict({"prefix": "2001:db8:1::/64"}, **lifetimes)
        refused(leaf1, {"prefix": [prefix]}, "must not exceed valid-lifetime")
    refused(leaf1, {"dns": {"search-domain": ["."]}}, "no search domain")
    for twice in (["Lab.Example", "lab.example"], ["lab.example", "lab.example."]):
        refused(leaf1, {"dns": {"search-domain": twice}}, "is the same name")
    # the default route has one lifetime, the router's
    refused(leaf1, {"route": [{"prefix": "::/0"}]}, "default route is the router")
    refused(
        leaf1,
        {"router-lifetime": 0, "route": [{"prefix": "::/0", "lifetime": 300}]},
        "default route is the router",
        router_flag="disable",
    )
    # the source must exist and have IPv6
    refused(leaf1, {"source": {"anycast": "nope"}}, "leafref")
    refused(
        leaf1,
        {"source": {"unique": [None]}},
        "needs an IPv6 link-local",
        unique_ll="none",
    )


def test_one_router_from_the_anycast_set():
    """Both leaves send from gw100v6, with the set's link-local and MAC. h1
    has exactly one default router, a SLAAC address from the prefix of the
    unique addresses, and reaches the anycast and both unique addresses.
    Each leaf also hears the other one's advertisements."""
    tgen = _tgen()
    h1 = tgen.gears["h1"]
    for name in LEAVES:
        apply(tgen.gears[name], dict(FAST))
    for name in LEAVES:
        expect(
            check_ra_oper,
            tgen.gears[name],
            100,
            "sending",
            oper_device="gw100v6",
            oper_source_address=VLL,
            oper_source_mac=VMAC6,
            send_detail=None,
        )
    expect(check_routers, h1, H1DEV, ROUTER, count=40)
    expect(check_slaac, h1, H1DEV, PREFIX6)
    for target in (vip6(100), unique_ip6("leaf1", 100), unique_ip6("leaf2", 100)):
        expect(ping6, h1, target, count=40)
    for name in LEAVES:
        leaf = tgen.gears[name]
        wait_sent(leaf, 2)
        oper = ra_oper(leaf, 100)
        assert oper["advertisements-received"] > 0 and "last-sent" in oper, oper


def test_defaults_on_the_wire():
    """With nothing but the intervals configured an advertisement carries
    the defaults of RFC 4861: hop limit 64, no flags, medium preference, a
    router lifetime of 3 times max-interval, the source link-layer address
    and the prefix of the unique addresses as on-link and autonomous for
    30 and 7 days. Both leaves send the same, 3 to 4 seconds apart."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    cap = Capture(leaf1, "leaf1-eth0", underlay=True)
    for name in LEAVES:
        wait_sent(tgen.gears[name], 4)
    ras, _ = cap.stop()

    want = {
        "type": "ra",
        "smac": VMAC6,
        "src": VLL,
        "hop": 64,
        "M": 0,
        "O": 0,
        "prf": PRF["medium"],
        "lifetime": 12,
        "reachable": 0,
        "retrans": 0,
        "slla": VMAC6,
        "mtu": None,
        "prefixes": [(PREFIX6, 1, 1, 2592000, 604800)],
        "routes": [],
        "rdnss": [],
        "dnssl": [],
    }
    for name in LEAVES:
        mine = by_leaf(ras, name)
        assert len(mine) >= 3, (name, ras)
        for r in mine:
            assert content(r) == want, (name, r)
            assert r["dst"] == "ff02::1" and r["dmac"] == "33:33:00:00:00:01", r
        gaps = [b["time"] - a["time"] for a, b in zip(mine, mine[1:])]
        # never sooner than min-interval, and the timer is no slower than
        # max-interval plus the load of the test host
        assert all(2.9 <= g <= 6 for g in gaps), (name, gaps)


def test_not_a_default_router():
    """router-lifetime 0 needs no router flag in the routes, and h1 drops
    the default router while it keeps its address from the prefix."""
    tgen = _tgen()
    h1 = tgen.gears["h1"]
    ra = dict(FAST)
    ra["router-lifetime"] = 0
    for name in LEAVES:
        apply(tgen.gears[name], ra, router_flag="disable")
    expect(
        lambda: None if default_routers(h1, H1DEV) == [] else default_routers(h1, H1DEV)
    )
    expect(check_slaac, h1, H1DEV, PREFIX6)
    for name in LEAVES:
        apply(tgen.gears[name], dict(FAST))
    expect(check_routers, h1, H1DEV, ROUTER, count=40)


def test_solicitation_answered_to_the_host():
    """With half an hour between advertisements h1's solicitation is still
    answered at once, by both leaves and to h1 alone. One from the
    unspecified address is answered to all nodes. Three answers to h1 are
    three packets sent and no advertisement to all nodes: sent-to-all-nodes,
    which the guide's retirement waits for, stands still."""
    tgen = _tgen()
    h1 = tgen.gears["h1"]
    slow = {"max-interval": 1800, "min-interval": 1350}
    # the change itself goes out once more, then the long interval runs
    sent = {n: ra_sent(tgen.gears[n], 100) for n in LEAVES}
    for name in LEAVES:
        apply(tgen.gears[name], slow)
    for name in LEAVES:
        expect(check_ra_sent, tgen.gears[name], 100, sent[name] + 1)
    # that one may have been on its way before the commit: the commit's own
    # follows within 3 seconds of it, and after 4 quiet ones nothing is due
    for name in LEAVES:
        expect(check_ra_quiet, tgen.gears[name], 100, 4)
    before = {n: ra_oper(tgen.gears[n], 100) for n in LEAVES}

    cap = Capture(h1, H1DEV)
    solicit(h1, H1DEV, host_mac(h1))
    for name in LEAVES:
        expect(check_ra_sent, tgen.gears[name], 100, before[name]["sent"] + 1)
    ras, rss = cap.stop()
    h1_ll, h1_mac = link_local(h1, H1DEV), host_mac(h1)
    answers = [r for r in ras if r["dst"] == h1_ll]
    assert len(rss) == 1 and len(answers) == 2, (rss, ras)
    for r in answers:
        assert (r["dmac"], r["src"], r["smac"], r["lifetime"]) == (
            h1_mac,
            VLL,
            VMAC6,
            5400,
        ), r
    for name in LEAVES:
        oper = ra_oper(tgen.gears[name], 100)
        assert oper["solicits-received"] == before[name]["solicits-received"] + 1, oper

    before = {n: ra_oper(tgen.gears[n], 100) for n in LEAVES}
    cap = Capture(h1, H1DEV)
    solicit(h1, H1DEV, host_mac(h1), src="::")
    for name in LEAVES:
        expect(check_ra_sent, tgen.gears[name], 100, before[name]["sent"] + 1)
    ras, _ = cap.stop()
    assert ras and all(r["dst"] == "ff02::1" for r in ras), ras
    for name in LEAVES:
        oper = ra_oper(tgen.gears[name], 100)
        assert oper["sent-to-all-nodes"] == before[name]["sent-to-all-nodes"] + 1, oper

    before = {n: ra_oper(tgen.gears[n], 100) for n in LEAVES}
    for asked in range(1, 4):
        solicit(h1, H1DEV, host_mac(h1))
        for name in LEAVES:
            expect(check_ra_sent, tgen.gears[name], 100, before[name]["sent"] + asked)
    for name in LEAVES:
        oper = ra_oper(tgen.gears[name], 100)
        assert oper["sent"] == before[name]["sent"] + 3, oper
        assert oper["sent-to-all-nodes"] == before[name]["sent-to-all-nodes"], oper
    for name in LEAVES:
        apply(tgen.gears[name], dict(FAST))
