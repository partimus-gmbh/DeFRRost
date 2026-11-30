#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
IPv6 router advertisements of an IRB (irb/router-advertisement) with an
anycast set as their source.

VNI 100 is dual-stack on both leaves: vlan100 carries the leaf's unique
MAC and addresses, the IPv4 part of anycast set gw lives on gw100
(00:00:5e:00:01:01) and its IPv6 part on gw100v6 (00:00:5e:00:02:01,
link-local fe80::1, no autoconfigured link-local). Both leaves send the
set's router advertisements from gw100v6, so h1 behind leaf1 has one
default router, fe80::1 at the shared MAC, whichever leaf sends.

Advertisements are told apart by where they are captured: on h1's port as
h1 sees them, on leaf1's underlay port inside VXLAN, where the outer
source address names the leaf.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.common_config import start_router_daemons
from lib.topogen import get_topogen

from irb_edge_common import (
    config,
    LEAF_LO,
    LEAVES,
    ROOT,
    VLL,
    VMAC4,
    VMAC6,
    VPLS,
    add_macvlan,
    addr,
    base_dataplane,
    bd,
    check_type2,
    check_vteps,
    edit_ok,
    edit_refused,
    expect,
    host_mac,
    host_ports,
    local_fdb,
    mode2_devices,
    services,
    set_leaf,
    set_setting,
    start,
    unique_ip,
    unique_ip6,
    unique_mac,
    vip,
    vip6,
    vpls,
)
from irb_ra_common import (
    INFINITE,
    PRF,
    Capture,
    RouteWatch,
    check_ra_oper,
    check_ra_quiet,
    check_ra_sent,
    check_ra_sent_to_all,
    check_default_routes,
    check_onlink,
    check_no_repeats,
    check_paced,
    check_route,
    check_routers,
    check_slaac,
    content,
    default_routers,
    is_withdrawal,
    withdrawn,
    link_local,
    ra_oper,
    ra_sent,
    ra_sent_to_all,
    slaac_addresses,
    solicit,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PREFIX6 = "2001:db8:100::/64"
H1DEV = "h1-eth0"
# the shortest intervals the model takes: an advertisement every 3 to 4 s
FAST = {"max-interval": 4, "min-interval": 3}
ROUTER = {VLL: VMAC6}


def dataplane(leaf):
    base_dataplane(leaf)
    mode2_devices(leaf, 100)
    addr(leaf, "vlan100", unique_ip6(leaf.name, 100) + "/64")
    add_macvlan(leaf, "gw100v6", "vlan100", VMAC6)
    addr(leaf, "gw100v6", VLL + "/64")
    addr(leaf, "gw100v6", vip6(100) + "/128")
    local_fdb(leaf, VMAC6, 100)
    leaf.cmd_raises("bridge link set dev vxlan0 neigh_suppress on")
    host_ports(leaf)


def irb(leaf, ra=None, router_flag="enable", unique_ll=None):
    node = {
        "dataplane": {"linux": {"unique-on-interface": "svi"}},
        "unique": {
            "ipv4": {"address": [unique_ip(leaf, 100) + "/24"]},
            "ipv6": {"address": [unique_ip6(leaf, 100) + "/64"]},
        },
        "anycast": [
            {
                "name": "gw",
                "ipv4": [vip(100)],
                "ipv6": {"link-local": VLL, "address": [vip6(100)]},
            }
        ],
    }
    if router_flag:
        node["advertise-router-flag"] = router_flag
    if unique_ll:
        node["unique"]["ipv6"]["link-local"] = unique_ll
    if ra is not None:
        node["router-advertisement"] = ra
    return node


def apply(leaf, ra, **kwargs):
    """Make ra the IRB's whole router-advertisement container (None: none)
    in one commit: leaves that ra lacks are unset after it."""
    edit_ok(leaf, "replace", ROOT, services(vpls(100, irb(leaf.name, ra, **kwargs))))


def refused(leaf, ra, message, **kwargs):
    "A commit of ra is refused with message and changes nothing."
    edit_refused(
        leaf,
        "replace",
        ROOT,
        services(vpls(100, irb(leaf.name, ra, **kwargs))),
        message,
        ROOT,
    )


def ping6(host, target):
    out = host.run("ping -6 -c 1 -W 1 %s" % target)
    return None if " 0% packet loss" in out else out


def stop_zebra(leaf):
    "Stop zebra the orderly way (SIGTERM) and wait until it is gone."
    pid = leaf.cmd_raises("cat /var/run/frr/zebra.pid").strip()
    leaf.cmd_raises("kill -TERM %s" % pid)

    def gone():
        return None if leaf.run("kill -0 %s 2>&1" % pid).strip() else "zebra still runs"

    expect(gone, count=60)


def wait_sent(leaf, more):
    "Wait until the leaf sent more further advertisements, of any kind."
    expect(check_ra_sent, leaf, 100, ra_sent(leaf, 100) + more, count=60)


def wait_sent_to_all(leaf, more):
    "Wait until the leaf sent more further advertisements to all nodes."
    expect(check_ra_sent_to_all, leaf, 100, ra_sent_to_all(leaf, 100) + more, count=60)


def by_leaf(ras, name):
    "The advertisements of an underlay capture that leaf name sent."
    return [r for r in ras if r["outer"] == LEAF_LO[name]]


def nothing_owed(tgen):
    "Both leaves send, and told hosts all they are to drop."
    for name in LEAVES:
        expect(
            check_ra_oper,
            tgen.gears[name],
            100,
            "sending",
            pending_withdrawals=0,
            count=40,
        )


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(mod, dataplane)
    h1 = tgen.gears["h1"]
    h1.cmd_raises("sysctl -w net.ipv6.conf.%s.accept_ra=2" % H1DEV)
    h1.cmd_raises("sysctl -w net.ipv6.conf.%s.autoconf=1" % H1DEV)
    h1.cmd_raises("sysctl -w net.ipv6.conf.%s.accept_ra_rt_info_max_plen=64" % H1DEV)


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def test_evpn_convergence():
    "Both leaves see each other as remote VTEP."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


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


FULL = {
    "max-interval": 4,
    "min-interval": 3,
    "router-lifetime": 100,
    "router-preference": "high",
    "current-hop-limit": 60,
    "reachable-time": 5000,
    "retransmit-time": 2000,
    "mtu": 1400,
    "managed-configuration": "enable",
    "other-configuration": "enable",
    "prefix": [
        {"prefix": PREFIX6, "autonomous": "disable"},
        {
            "prefix": "2001:db8:1::/64",
            "on-link": "disable",
            "valid-lifetime": "infinite",
            "preferred-lifetime": 3600,
        },
        {"prefix": "2001:db8:2::/64", "valid-lifetime": 0, "preferred-lifetime": 0},
    ],
    "route": [
        {"prefix": "2001:db8:f00::/48", "preference": "low", "lifetime": 300},
        {"prefix": "2001:db8:f01::/64"},
        {"prefix": "2001:db8:f02::/80", "preference": "high", "lifetime": "infinite"},
    ],
    "dns": {
        "server": ["2001:db8::53", "2001:db8::54"],
        "search-domain": ["example.com", "lab.example.org"],
        "lifetime": 600,
    },
}

FULL_WIRE = {
    "type": "ra",
    "smac": VMAC6,
    "src": VLL,
    "hop": 60,
    "M": 1,
    "O": 1,
    "prf": PRF["high"],
    "lifetime": 100,
    "reachable": 5000,
    "retrans": 2000,
    "slla": VMAC6,
    "mtu": 1400,
    # sorted by prefix: the list entry replaced the automatic one
    "prefixes": [
        ("2001:db8:1::/64", 0, 1, INFINITE, 3600),
        ("2001:db8:2::/64", 1, 1, 0, 0),
        (PREFIX6, 1, 0, 2592000, 604800),
    ],
    # sorted as the test sorts them
    "routes": [
        ("2001:db8:f00::/48", PRF["low"], 300),
        ("2001:db8:f01::/64", PRF["medium"], 12),
        ("2001:db8:f02::/80", PRF["high"], INFINITE),
    ],
    "rdnss": [(600, "2001:db8::53"), (600, "2001:db8::54")],
    "dnssl": [(600, "example.com"), (600, "lab.example.org")],
}


def captured_content(tgen):
    """What each leaf sends now, once it is steady: of five further
    advertisements per leaf the last two, which must be equal. What the
    last commit took out is withdrawn first."""
    leaf1 = tgen.gears["leaf1"]
    nothing_owed(tgen)
    cap = Capture(leaf1, "leaf1-eth0", underlay=True)
    for name in LEAVES:
        wait_sent(tgen.gears[name], 5)
    ras, _ = cap.stop()
    assert check_paced(ras) is None and check_no_repeats(ras) is None
    seen = {}
    for name in LEAVES:
        mine = [content(r) for r in by_leaf(ras, name)]
        assert len(mine) >= 2 and mine[-1] == mine[-2], (name, mine)
        seen[name] = mine[-1]
    return seen


def test_every_leaf_on_the_wire():
    """Every leaf of the model set to another value than its default shows
    in the advertisements of both leaves, which stay identical: the
    numbers, the flags, an MTU option, prefixes with their flags and
    lifetimes (a list entry replaces the automatic prefix), routes with
    preference and lifetime, DNS servers and search domains."""
    tgen = _tgen()
    h1 = tgen.gears["h1"]
    for name in LEAVES:
        apply(tgen.gears[name], dict(FULL))
    seen = captured_content(tgen)
    for name in LEAVES:
        # the routes come in the order of the configuration's list
        seen[name]["routes"].sort()
        assert seen[name] == FULL_WIRE, (name, seen[name])

    # h1 takes the routes: the route information options are well-formed
    def h1_route():
        out = h1.cmd_raises("ip -6 route show 2001:db8:f00::/48 dev %s" % H1DEV)
        return None if "via %s" % VLL in out and "pref low" in out else out

    expect(h1_route)
    expect(check_routers, h1, H1DEV, ROUTER)

    # The DNS lists go out in the order the user gave them, also after an
    # entry moved or a new one came in front of the others.
    servers, domains = FULL["dns"]["server"], FULL["dns"]["search-domain"]
    for servers, domains in (
        (servers[::-1], domains[::-1]),
        (["2001:db8::55"] + servers[::-1], ["first.example.net"] + domains[::-1]),
    ):
        ra = dict(FULL)
        ra["dns"] = {"server": servers, "search-domain": domains, "lifetime": 600}
        for name in LEAVES:
            apply(tgen.gears[name], ra)
        seen = captured_content(tgen)
        for name in LEAVES:
            assert seen[name]["rdnss"] == [(600, s) for s in servers], seen[name]
            assert seen[name]["dnssl"] == [(600, d) for d in domains], seen[name]


def test_switches_off_on_the_wire():
    """The switches in their other state: explicit disable equals unset for
    the two flags, auto-prefixes disable leaves only the listed prefix,
    DNS options without a lifetime live 3 times max-interval, and
    router-lifetime 0 with a preference sends medium (RFC 4191)."""
    tgen = _tgen()
    ra = {}
    ra.update(FAST)
    ra.update(
        {
            "managed-configuration": "disable",
            "other-configuration": "disable",
            "auto-prefixes": "disable",
            "router-lifetime": 0,
            "router-preference": "high",
            "prefix": [
                {
                    "prefix": "2001:db8:1::/64",
                    "on-link": "enable",
                    "autonomous": "enable",
                }
            ],
            "dns": {"server": ["2001:db8::53"], "search-domain": ["example.com"]},
        }
    )
    for name in LEAVES:
        apply(tgen.gears[name], ra)
    seen = captured_content(tgen)
    for name in LEAVES:
        got = seen[name]
        assert (got["M"], got["O"]) == (0, 0), got
        assert got["prefixes"] == [("2001:db8:1::/64", 1, 1, 2592000, 604800)], got
        assert got["rdnss"] == [(12, "2001:db8::53")], got
        assert got["dnssl"] == [(12, "example.com")], got
        assert (got["lifetime"], got["prf"]) == (0, PRF["medium"]), got

    # auto-prefixes enable is the same as unset, and a low preference
    ra["auto-prefixes"] = "enable"
    ra["dns"]["lifetime"] = "infinite"
    ra["router-lifetime"] = 100
    ra["router-preference"] = "low"
    for name in LEAVES:
        apply(tgen.gears[name], ra)
    seen = captured_content(tgen)
    for name in LEAVES:
        got = seen[name]
        assert got["prefixes"] == [
            ("2001:db8:1::/64", 1, 1, 2592000, 604800),
            (PREFIX6, 1, 1, 2592000, 604800),
        ], got
        assert got["rdnss"] == [(INFINITE, "2001:db8::53")], got
        assert (got["lifetime"], got["prf"]) == (100, PRF["low"]), got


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


def test_a_prefix_flag_switched_off_is_withdrawn():
    """h1 has a prefix as on-link and has formed an address in it. With
    only on-link switched off h1 drops the on-link route and keeps the
    address as it is. With only autonomous switched off the address is
    deprecated at once and valid for two hours at most, and the on-link
    route stays. A cleared flag alone would change neither at a host."""
    tgen = _tgen()
    h1 = tgen.gears["h1"]
    prefix = "2001:db8:5::/64"

    def push(**flags):
        ra = dict(FAST)
        ra["prefix"] = [dict({"prefix": prefix}, **flags)]
        for name in LEAVES:
            apply(tgen.gears[name], ra)

    def address(preferred):
        "h1's address in the prefix is preferred, or deprecated and short-lived."
        addrs = slaac_addresses(h1, H1DEV, prefix)
        if len(addrs) != 1:
            return "h1 addresses in %s: %s" % (prefix, addrs)
        _, pref, valid = addrs[0]
        if preferred and (pref < 600000 or valid < 2500000):
            return "h1 address not as advertised: %s" % (addrs,)
        if not preferred and (pref != 0 or not 0 < valid <= 7200):
            return "h1 address not deprecated for two hours at most: %s" % (addrs,)
        return None

    push()
    expect(check_onlink, h1, H1DEV, prefix)
    expect(address, True)

    push(**{"on-link": "disable"})
    expect(check_onlink, h1, H1DEV, prefix, present=False)
    expect(address, True)
    push()
    expect(check_onlink, h1, H1DEV, prefix)
    expect(address, True)

    push(autonomous="disable")
    expect(address, False)
    expect(check_onlink, h1, H1DEV, prefix)
    for name in LEAVES:
        apply(tgen.gears[name], dict(FAST))


def test_an_entry_kept_through_commits_is_one_entry():
    """The default route and a DNS server stay through four commits that
    change something else, and every leaf advertises after each. Then both
    are retired: each leaf owes exactly two withdrawals, and each of its
    next three advertisements names the server once."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    server = "2001:db8::55"
    keep = dict(FAST, dns={"server": [server]})
    keep["router-lifetime"] = 9000
    for hop in range(30, 34):
        for name in LEAVES:
            apply(tgen.gears[name], dict(keep, **{"current-hop-limit": hop}))
        for name in LEAVES:
            wait_sent(tgen.gears[name], 1)
    nothing_owed(tgen)

    cap = Capture(leaf1, "leaf1-eth0", underlay=True)
    retired = dict(FAST)
    retired["router-lifetime"] = 0
    for name in LEAVES:
        apply(tgen.gears[name], retired)
        expect(check_ra_oper, tgen.gears[name], 100, "sending", pending_withdrawals=2)
    nothing_owed(tgen)
    for name in LEAVES:
        wait_sent(tgen.gears[name], 1)
    ras, _ = cap.stop()
    assert check_paced(ras) is None and check_no_repeats(ras) is None
    for name in LEAVES:
        told = [withdrawn(r) for r in by_leaf(ras, name) if withdrawn(r)]
        assert told == [{"rdnss": [server]}] * 3, (name, ras)
    assert default_routers(h1, H1DEV) == []
    for name in LEAVES:
        apply(tgen.gears[name], dict(FAST))
    expect(check_routers, h1, H1DEV, ROUTER, count=40)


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


def no_departure(ras):
    "No captured advertisement tells the hosts that the router is gone."
    gone = [r for r in ras if r["lifetime"] == 0]
    assert not gone, gone


def test_a_node_stops_and_the_router_stays():
    """leaf1 stops sending in every way it can: admin-state disable, the
    configuration removed, zebra stopped. It never announces that, because
    leaf2 still serves the router: h1 sees no advertisement with router
    lifetime 0 and keeps its default router throughout."""
    tgen = _tgen()
    h1, leaf1, leaf2 = (tgen.gears[n] for n in ("h1", "leaf1", "leaf2"))
    expect(check_routers, h1, H1DEV, ROUTER, count=40)
    cap = Capture(h1, H1DEV)

    off = dict(FAST)
    off["admin-state"] = "disable"
    apply(leaf1, off)
    expect(
        check_ra_oper,
        leaf1,
        100,
        "disabled",
        oper_device=None,
        oper_source_address=None,
    )
    sent = ra_sent(leaf1, 100)
    wait_sent(leaf2, 2)
    assert ra_sent(leaf1, 100) == sent
    expect(check_routers, h1, H1DEV, ROUTER)

    apply(leaf1, dict(FAST))
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="gw100v6")
    apply(leaf1, None)
    assert ra_oper(leaf1, 100) == {}
    wait_sent(leaf2, 2)
    expect(check_routers, h1, H1DEV, ROUTER)

    apply(leaf1, dict(FAST))
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="gw100v6")
    stop_zebra(leaf1)
    wait_sent(leaf2, 2)
    expect(check_routers, h1, H1DEV, ROUTER)

    ras, _ = cap.stop()
    no_departure(ras)

    # zebra is back and sends again, from mgmtd's replay of the configuration
    start_router_daemons(tgen, "leaf1", ["zebra"])
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="gw100v6", count=60)
    wait_sent(leaf1, 2)
    expect(check_vteps, tgen, count=60)


def test_zebra_stops_with_ipv6_nd_on_the_device():
    """leaf1's sending device also has 'ipv6 nd' advertisements switched
    on, which rest. When zebra stops they stay silent too: h1 sees no
    advertisement with router lifetime 0 and keeps the router that leaf2
    still serves."""
    tgen = _tgen()
    h1, leaf1, leaf2 = (tgen.gears[n] for n in ("h1", "leaf1", "leaf2"))
    own = "configure terminal\ninterface gw100v6 vrf t10\n"
    for name in LEAVES:
        apply(tgen.gears[name], dict(FAST))
    config(leaf1, own + "no ipv6 nd suppress-ra\n")
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="gw100v6")
    expect(check_routers, h1, H1DEV, ROUTER, count=40)

    cap = Capture(h1, H1DEV)
    wait_sent(leaf1, 1)
    stop_zebra(leaf1)
    wait_sent(leaf2, 2)
    ras, _ = cap.stop()
    no_departure(ras)
    assert {(r["src"], r["smac"]) for r in ras} == {(VLL, VMAC6)}, ras
    expect(check_routers, h1, H1DEV, ROUTER)

    start_router_daemons(tgen, "leaf1", ["zebra"])
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="gw100v6", count=60)
    config(leaf1, own + "ipv6 nd suppress-ra\n")
    wait_sent(leaf1, 2)
    expect(check_vteps, tgen, count=60)


def test_the_device_decides():
    """The node sends while the device of the source set has the set's
    link-local and is up, and says why it does not: device-down for a
    device that is down or protodown, no-source-address without the
    link-local, no-device without a device of the set's MAC, wrong-vrf
    for a device outside the tenant's VRF. Nothing is announced on the
    way, and the advertisements come back with the device."""
    tgen = _tgen()
    h1, leaf1, leaf2 = (tgen.gears[n] for n in ("h1", "leaf1", "leaf2"))
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="gw100v6")
    cap = Capture(h1, H1DEV)

    def sending_again():
        expect(
            check_ra_oper,
            leaf1,
            100,
            "sending",
            oper_device="gw100v6",
            oper_source_address=VLL,
        )
        wait_sent(leaf1, 1)

    def stopped(state, detail):
        expect(check_ra_oper, leaf1, 100, state, detail, oper_device=None)
        sent = ra_sent(leaf1, 100)
        wait_sent(leaf2, 2)
        assert ra_sent(leaf1, 100) == sent

    leaf1.cmd_raises("ip link set gw100v6 down")
    stopped("device-down", "gw100v6")
    leaf1.cmd_raises("ip link set gw100v6 up")
    # the kernel drops IPv6 addresses with the link
    for a in (VLL + "/64", vip6(100) + "/128"):
        leaf1.cmd_raises("ip addr replace %s dev gw100v6 nodad" % a)
    sending_again()

    leaf1.cmd_raises("ip link set gw100v6 protodown on")
    stopped("device-down", "gw100v6")
    leaf1.cmd_raises("ip link set gw100v6 protodown off")
    sending_again()

    addr(leaf1, "gw100v6", VLL + "/64", add=False)
    stopped("no-source-address", "%s is not on gw100v6" % VLL)
    addr(leaf1, "gw100v6", VLL + "/64")
    sending_again()

    leaf1.cmd_raises("ip link set gw100v6 address 00:00:5e:00:02:99")
    stopped("no-device", "no device with MAC %s" % VMAC6)
    leaf1.cmd_raises("ip link set gw100v6 address %s" % VMAC6)
    sending_again()

    leaf1.cmd_raises("ip link set gw100v6 nomaster")
    stopped("wrong-vrf", "gw100v6 is in VRF default")
    leaf1.cmd_raises("ip link set gw100v6 master t10")
    for a in (VLL + "/64", vip6(100) + "/128"):
        leaf1.cmd_raises("ip addr replace %s dev gw100v6 nodad" % a)
    sending_again()

    ras, _ = cap.stop()
    no_departure(ras)
    expect(check_routers, h1, H1DEV, ROUTER)


def test_interface_configuration_rests():
    """'ipv6 nd' settings on the device that sends for the IRB are not
    sent while the IRB has it, also not the final advertisement when they
    are switched off again. Without the IRB's router-advertisement the
    interface sends its own, and rests again when the IRB is back."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    own = "configure terminal\ninterface gw100v6 vrf t10\n"
    apply(tgen.gears["leaf2"], None)

    def leaf1_lifetimes(count=3):
        cap = Capture(leaf1, "leaf1-eth0", underlay=True)
        wait = ra_oper(leaf1, 100)
        if wait:
            wait_sent(leaf1, count)
        else:
            sent = lambda: int(
                leaf1.vtysh_cmd("show interface gw100v6 json", isjson=True)[
                    "gw100v6"
                ].get("ndRouterAdvertisementsSent", 0)
            )
            base = sent()
            expect(lambda: None if sent() >= base + count else sent(), count=60)
        ras, _ = cap.stop()
        return sorted({r["lifetime"] for r in by_leaf(ras, "leaf1")[1:]})

    config(
        leaf1,
        own + "no ipv6 nd suppress-ra\nipv6 nd ra-interval 3\nipv6 nd ra-lifetime 77\n",
    )
    assert leaf1_lifetimes() == [12]
    log = leaf1.run("cat %s/zebra.log" % leaf1.gearlogdir)
    assert 'the interface\'s own "ipv6 nd" configuration rests' in log

    # the interface's settings off and on again under the IRB: nothing of them is sent
    config(leaf1, own + "ipv6 nd suppress-ra\n")
    config(leaf1, own + "no ipv6 nd suppress-ra\n")
    assert leaf1_lifetimes() == [12]

    apply(leaf1, None)
    assert leaf1_lifetimes() == [77]
    apply(leaf1, dict(FAST))
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="gw100v6")
    assert leaf1_lifetimes() == [12]

    config(
        leaf1,
        own + "ipv6 nd suppress-ra\nno ipv6 nd ra-lifetime\nno ipv6 nd ra-interval\n",
    )
    assert leaf1_lifetimes() == [12]
    apply(tgen.gears["leaf2"], dict(FAST))
    expect(check_routers, h1, H1DEV, ROUTER, count=40)


NONE_LOG = "vpls bd100: router-advertisement announces a default router"


def none_logged(leaf):
    "How often zebra logged the send-none warning for bd100."
    log = leaf.run("cat %s/zebra.log" % leaf.gearlogdir)
    return log.count(NONE_LOG)


def check_none_warning(leaf, on):
    "irb/router-advertisement/warning of bd100 has no-arp-nd-community exactly when on."
    have = ra_oper(leaf, 100).get("warning")
    want = ["no-arp-nd-community"] if on else None
    if have != want:
        return "%s bd100 router-advertisement warning: %s, expected %s" % (
            leaf.name,
            have,
            want,
        )
    return None


def test_send_none_warning():
    """evpn/arp-nd-community/send none in a domain of the bridge domain
    while its IRB announces a default router (router-lifetime unset or
    above 0) is accepted with the warning no-arp-nd-community in the IRB's
    router-advertisement state, and logged once when the case begins. The
    warning comes and goes with every way into and out of the case: none
    at the node, the domain or the bridge domain, a more specific level
    with another value, router-lifetime 0 and above 0, router-advertisement
    removed and added again. A change inside the case logs nothing more.
    Every commit is accepted (edit_ok)."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    send = "arp-nd-community/send"
    ra_xpath = VPLS.format(bd(100)) + "/irb/router-advertisement"
    apply(leaf2, dict(FAST))
    expect(check_ra_oper, leaf2, 100, "sending")
    base = none_logged(leaf2)

    steps = [
        # (what changes, warning on after it, case begins with it)
        (lambda: set_setting(leaf2, send, "none", "global"), True, True),
        (lambda: set_setting(leaf2, send, "always", "domain"), False, False),
        (lambda: set_setting(leaf2, send, "none", "bridge-domain", 100), True, True),
        (lambda: set_setting(leaf2, send, "none", "domain"), True, False),
        (
            lambda: set_setting(leaf2, send, "gateway-only", "bridge-domain", 100),
            False,
            False,
        ),
        (lambda: set_setting(leaf2, send, None, "bridge-domain", 100), True, True),
        (
            lambda: set_leaf(leaf2, 100, "irb/router-advertisement/router-lifetime", 0),
            False,
            False,
        ),
        (
            lambda: set_leaf(
                leaf2, 100, "irb/router-advertisement/router-lifetime", 100
            ),
            True,
            True,
        ),
        (lambda: edit_ok(leaf2, "remove", ra_xpath), False, False),
        (
            lambda: set_leaf(leaf2, 100, "irb/router-advertisement", dict(FAST)),
            True,
            True,
        ),
        (lambda: set_setting(leaf2, send, None, "domain"), True, False),
        (lambda: set_setting(leaf2, send, None, "global"), False, False),
        (lambda: set_setting(leaf2, send, "none", "domain"), True, True),
        (lambda: set_setting(leaf2, send, None, "domain"), False, False),
    ]
    logged = base
    for i, (change, on, begins) in enumerate(steps):
        change()
        expect(check_none_warning, leaf2, on, count=15)
        if begins:
            logged += 1
            expect(lambda: None if none_logged(leaf2) == logged else none_logged(leaf2))
        assert none_logged(leaf2) == logged, "step %d: %d log lines, expected %d" % (
            i,
            none_logged(leaf2),
            logged,
        )

    apply(leaf2, dict(FAST))


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
