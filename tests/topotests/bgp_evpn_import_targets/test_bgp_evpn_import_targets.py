#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What a leaf makes of the routes of the peers on its Ethernet segment while
they change.

hm is attached to leaf1 and to leaf2: hostbond1 on both is the all-active
segment ESI 03:44:38:39:ff:ff:01:00:00:01 in VLAN 100 (VNI 100). x is ExaBGP
(lib/exabgp6_peer.py), for leaf1 a third VTEP with the segment. leaf1 has the
DF preference 30000, so it is the DF only while no peer with a higher one is
in the election.

A peer that changes its preference is in the election all the time. leaf1
changes its role once if the new preference says so, else not at all: in
between it would forward the broadcast, unknown and multicast frames that the
peer forwards too. The state at the end is right in either case, so the test
reads what zebra did on the way, from its log: a role that lasts for less than a
millisecond is in no answer of a show command. bgpd elects and says for each EVI
whether leaf1 forwards: zebra logs each word that is news to it, and each role
of the segment that follows with the number of EVIs it forwards for. Both have to
be what is due, no more and no less. bgpd's log tells what it said about the
peer.

An ES route without any route target, whose ES-Import target a policy took, is
gone when it is withdrawn: leaf1 is the DF again.
"""

import os
import re
import signal
import sys
import json
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import exabgp6_peer, topotest
from lib.evpn import evpn_df_preferences, evpn_zebra_es
from lib.evpn_segment import no_segment_ok, preference_ok, segment_ok
from lib.mgmt_edit import config_loads_ok, edit_ok
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

LEAVES = ("leaf1", "leaf2")
ESI = "03:44:38:39:ff:ff:01:00:00:01"
ES_IF = "hostbond1"
X = "10.0.0.9"
OWN = 30000

ROLE = re.compile(
    r"df-change es (\S+) (non-df|df) to (non-df|df), for (\d+) of (\d+) EVIs;"
)
WORD = re.compile(r"es (\S+) evi (\d+): word (\d+) with number \d+ is news")
# enum evpn_df_word
WORDS = {"0": "none", "1": "non-df", "2": "df"}
VNI = "100"


def build_topo(tgen):
    "Leaves and x on s1, hm on both leaves."
    switch = tgen.add_switch("s1")
    for name in LEAVES:
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])
    tgen.add_host("x", X + "/24", "via 10.0.0.1")
    switch.add_link(tgen.gears["x"])
    tgen.add_host("hm", "10.0.100.50/24", "via 10.0.100.1")
    for n, name in enumerate(LEAVES):
        tgen.add_link(
            tgen.gears[name], tgen.gears["hm"], name + "-eth1", "hm-eth%d" % n
        )


def dataplane(leaf, local):
    "The VLAN-aware bridge, the VXLAN device with VNI 100 and hostbond1."
    for cmd in (
        "ip link add bridge type bridge vlan_filtering 1 vlan_default_pvid 0",
        "ip link set bridge up",
        "ip link add vxlan0 type vxlan dstport 4789 local %s nolearning external"
        % local,
        "ip link set vxlan0 master bridge addrgenmode none",
        "bridge link set dev vxlan0 vlan_tunnel on",
        "bridge link set dev vxlan0 learning off",
        "bridge vlan add vid 100 dev vxlan0",
        "bridge vlan add vid 100 dev vxlan0 tunnel_info id 100",
        "bridge vlan add vid 100 dev bridge self",
        "ip link set vxlan0 up",
        "ip link add %s type bond mode active-backup miimon 100" % ES_IF,
        "ip link set %s-eth1 down" % leaf.name,
        "ip link set %s-eth1 master %s" % (leaf.name, ES_IF),
        "ip link set %s-eth1 up" % leaf.name,
        "ip link set %s master bridge" % ES_IF,
        "bridge vlan add vid 100 dev %s pvid untagged" % ES_IF,
        "ip link set %s up" % ES_IF,
    ):
        leaf.cmd_raises(cmd)


class Injector(exabgp6_peer.Peer):
    "x, whose routes change on the session it has."

    def change(self, routes):
        "Returns when ExaBGP has read routes (lib/exabgp6_evpn.py)."
        text = json.dumps(list(routes))
        loaded = self.routes + ".loaded"
        with open(self.routes, "w", encoding="utf-8") as f:
            f.write(text)
        if os.path.exists(loaded):
            os.unlink(loaded)
        self.proc.send_signal(signal.SIGUSR1)

        def taken():
            if not os.path.exists(loaded):
                return "ExaBGP has not read its routes"
            with open(loaded, encoding="utf-8") as f:
                return None if f.read() == text else "ExaBGP reads its routes"

        expect(taken)


INJECTOR = []


def setup_module(mod):
    if not exabgp6_peer.installed():
        pytest.skip("ExaBGP 6 is not installed")
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for n, name in enumerate(LEAVES):
        router = tgen.gears[name]
        dataplane(router, "10.0.0.%d" % (n + 1))
        router.load_frr_config(
            os.path.join(CWD, "%s/frr.conf" % name),
            extra_daemons=[("bgpd", "--model")],
        )
    tgen.start_router()
    INJECTOR.append(Injector(tgen.gears["x"], tgen.logdir, "x", X, ["10.0.0.1"]))


def teardown_module(_mod):
    for injector in INJECTOR:
        injector.stop()
    get_topogen().stop_topology()


#
# the routes of x
#


# the color 7 (RFC 9012), no route target
COLOR = "030b000000000007"


def ad(tag):
    "An A-D route of x for the segment."
    return {
        "type": 1,
        "rd": X + ":1",
        "esi": ESI,
        "etag": tag,
        "vni": 0 if tag else 100,
        "rt": "65000:100",
        "nexthop": X,
    }


def ads():
    "Per ES and per EVI."
    return [ad(0xFFFFFFFF), ad(0)]


def es(pref):
    "x's ES route with the preference pref, or with nothing but a color."
    r = {
        "type": 4,
        "rd": X + ":2",
        "esi": ESI,
        "ip": X,
        "es_import": "44:38:39:ff:ff:01",
        "df": [[2, pref]],
        "nexthop": X,
    }
    if pref is None:
        r["ecom"] = COLOR
    return r


#
# what leaf1 knows and what it did
#


def check_df(leaf, df, peers=None):
    """None when leaf has the role df on the segment and zebra knows peers,
    {address: preference, None without an ES route}."""
    state = evpn_zebra_es(leaf, ESI)
    flags = state.get("flags", [])
    said = evpn_df_preferences(leaf, ESI)
    known = {
        v["vtep"]: said.get(v["vtep"]) if v["esRoute"] else None
        for v in state.get("vteps", [])
    }
    if "local" not in flags or "operUp" not in flags:
        return "%s: the segment is not up: %s" % (leaf.name, state)
    if peers is not None and known != peers:
        return "%s: zebra knows %s, not %s" % (leaf.name, known, peers)
    if df == ("nonDF" in flags):
        return "%s: flags %s, expected %s" % (leaf.name, flags, "df" if df else "nonDF")
    return None


def expect(*args):
    func = partial(*args)
    _, result = topotest.run_and_expect(func, None, count=60, wait=1)
    assert result is None, result


class Log:
    "The lines a daemon of a leaf logs from now on."

    def __init__(self, leaf, daemon):
        self.path = os.path.join(leaf.gearlogdir, daemon + ".log")
        self.start = os.path.getsize(self.path)

    def lines(self):
        with open(self.path, encoding="utf-8", errors="replace") as f:
            f.seek(self.start)
            return f.read().splitlines()


def roles(log):
    """The roles zebra gave leaf1 on the segment, each change with the EVIs it
    forwards for, of how many."""
    out = []
    for line in log.lines():
        m = ROLE.search(line)
        if m and m.group(1) == ESI and m.group(2) != m.group(3):
            out.append((m.group(3), int(m.group(4)), int(m.group(5))))
    return out


def words(log):
    "What zebra heard of bgpd for the EVIs of the segment, each word that was news."
    found = [WORD.search(line) for line in log.lines()]
    return [(m.group(2), WORDS[m.group(3)]) for m in found if m and m.group(1) == ESI]


def check_way(zebra, bgpd, due, peer):
    "On the way leaf1 had the roles due, for its one EVI, and none beside them."
    told = "told by bgpd: %s, %s" % (words(zebra), said(bgpd, peer))
    got = roles(zebra)
    assert got == [
        (role, 1 if role == "df" else 0, 1) for role in due
    ], "leaf1 was %s, %s" % (got, told)
    assert words(zebra) == [(VNI, role) for role in due], told


def said(log, peer):
    "What bgpd's log has about peer on the segment."
    return [l for l in log.lines() if "vtep %s " % peer in l and " active" in l]


def changed(tgen, action, df, peers, due, peer):
    """Run action: at the end leaf1 has the role df and knows peers, and the
    roles it had on the way are due."""
    leaf1 = tgen.gears["leaf1"]
    zebra, bgpd = Log(leaf1, "zebra"), Log(leaf1, "bgpd")
    action()
    expect(check_df, leaf1, df, peers)
    check_way(zebra, bgpd, due, peer)


def leaf2_preference(tgen, pref):
    preference_ok(tgen.gears["leaf2"], ES_IF, pref)


def test_the_configuration_loads():
    tgen = get_topogen()
    for name in LEAVES:
        config_loads_ok(tgen.gears[name])


def test_leaf2_is_the_df():
    tgen = get_topogen()
    expect(check_df, tgen.gears["leaf1"], False, {"10.0.0.2": 40000})
    expect(check_df, tgen.gears["leaf2"], True, {"10.0.0.1": OWN})


@pytest.mark.parametrize("pref", [50000, 40000])
def test_the_df_changes_its_preference(pref):
    "leaf2 stays the DF: leaf1 is not the DF at any moment."
    tgen = get_topogen()
    changed(
        tgen,
        partial(leaf2_preference, tgen, pref),
        False,
        {"10.0.0.2": pref},
        [],
        "10.0.0.2",
    )


def test_the_df_gives_its_role_away_and_takes_it():
    "leaf2 goes below leaf1's preference and above it again."
    tgen = get_topogen()
    for pref, df, due in ((20000, True, ["df"]), (40000, False, ["non-df"])):
        changed(
            tgen,
            partial(leaf2_preference, tgen, pref),
            df,
            {"10.0.0.2": pref},
            due,
            "10.0.0.2",
        )


def second_domain(leaf):
    "leaf's segment is in VLAN 200 (VNI 200) too."
    for cmd in (
        "bridge vlan add vid 200 dev vxlan0",
        "bridge vlan add vid 200 dev vxlan0 tunnel_info id 200",
        "bridge vlan add vid 200 dev bridge self",
        "bridge vlan add vid 200 dev %s" % ES_IF,
    ):
        leaf.cmd_raises(cmd)
    bd200 = {"name": "bd200", "domain": [{"name": "dc", "evpn": {"vni": 200}}]}
    edit_ok(
        leaf,
        "merge",
        "/frr-services:services",
        {"frr-services:services": {"vpls": [bd200]}},
    )


def test_another_route_target_of_the_ad_route():
    """leaf2, the DF, has the segment in a second bridge domain: its A-D per ES
    route gets a second route target. Its place in the election stays."""
    tgen = get_topogen()
    leaf1 = tgen.gears["leaf1"]

    def per_es_targets():
        out = leaf1.vtysh_cmd("show bgp l2vpn evpn route type 1 json", isjson=True)
        texts = [json.dumps(r) for rd, r in out.items() if rd.startswith("10.0.0.2:")]
        both = [t for t in texts if "RT:65000:100 RT:65000:200" in t]
        return None if both else "the A-D per ES route of leaf2: %s" % texts

    zebra, bgpd = Log(leaf1, "zebra"), Log(leaf1, "bgpd")
    second_domain(tgen.gears["leaf2"])
    expect(per_es_targets)
    expect(check_df, leaf1, False, {"10.0.0.2": 40000})
    check_way(zebra, bgpd, [], "10.0.0.2")


def test_the_session_of_the_df_ends_and_comes_back():
    "x is the DF and its session ends: leaf1 is the DF once, until x is back."
    tgen = get_topogen()
    injector = INJECTOR[0]
    leaf2_preference(tgen, 20000)
    expect(check_df, tgen.gears["leaf1"], True, {"10.0.0.2": 20000})
    injector.start(ads() + [es(50000)])
    expect(check_df, tgen.gears["leaf1"], False, {"10.0.0.2": 20000, X: 50000})
    changed(tgen, injector.stop, True, {"10.0.0.2": 20000}, ["df"], X)
    changed(
        tgen,
        partial(injector.start, ads() + [es(50000)]),
        False,
        {"10.0.0.2": 20000, X: 50000},
        ["non-df"],
        X,
    )


def segment(tgen, add):
    "The segment on leaf1's hostbond1, there or not."
    if add:
        segment_ok(tgen.gears["leaf1"], ES_IF, ESI, preference=OWN)
    else:
        no_segment_ok(tgen.gears["leaf1"], ES_IF)


def check_not_local(leaf):
    flags = evpn_zebra_es(leaf, ESI).get("flags", [])
    return "%s" % flags if "local" in flags else None


def es_route_known(leaf, known):
    "Whether leaf has the ES route of x in its global table."
    out = leaf.vtysh_cmd("show bgp l2vpn evpn route type 4 json", isjson=True)
    if bool(out.get(X + ":2")) == known:
        return None
    return "the ES route of x: %s" % out.get(X + ":2")


@pytest.mark.parametrize("before", [False, True], ids=["after", "before"])
def test_an_es_route_without_a_route_target_is_withdrawn(before):
    """x's ES route has no route target and comes after leaf1's segment or
    before it. It is withdrawn while x keeps its A-D routes: leaf1 is the
    DF."""
    tgen = get_topogen()
    leaf1 = tgen.gears["leaf1"]
    INJECTOR[0].change(ads())
    expect(es_route_known, leaf1, False)
    if before:
        segment(tgen, False)
        expect(check_not_local, leaf1)
    INJECTOR[0].change(ads() + [es(None)])
    expect(es_route_known, leaf1, True)
    if before:
        segment(tgen, True)
        expect(check_df, leaf1, None)
    INJECTOR[0].change(ads())
    expect(es_route_known, leaf1, False)
    expect(check_df, leaf1, True, {"10.0.0.2": 20000, X: None})


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
