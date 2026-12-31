#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A VPN route that a router passes on has the label of the router that made it.
It goes out with that router's next hop, or not at all: this router's address
beside a foreign label sends the packets to a label that is nothing here, or
the one of another tenant.

    r1 (AS 65001) --+-- r2 (AS 65001) ---- r3 (AS 65003)
    r4 (AS 65004) --+
       10.0.1.0/24, 2001:db8:1::/64
                          10.0.2.0/24, 2001:db8:2::/64

r2 is under test, r1, r3 and r4 have sessions with it alone. r3 and r4 are external
neighbors with the same settings, r4 is on one link with r1 and r3 is not. Each router has a VPN network of each family, with a label.
The IPv4 VPN runs over the IPv4 sessions, the IPv6 VPN over the IPv6 ones.
r1 has a labeled unicast network of each family too, on the same sessions.
"""

import json
import os
import sys
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edits_ok, vrf_xpath
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

NEIGHBOR = vrf_xpath("default", "/frr-bgp:bgp/neighbor[address='%s']/address-family/%s")
REASON = "labelOfAnotherRouter"
LABELED = "labeled-unicast"
IMPLICIT_NULL = 3


class Family:
    "The addresses and the networks of one VPN family."

    # pylint: disable=too-many-instance-attributes
    def __init__(self, name, link1, link2, network, label, labeled, elsewhere):
        self.name = name
        self.safi = "%s vpn" % name
        self.r1, self.r2_inside = link1 + "1", link1 + "2"
        self.r2, self.r3, self.r4 = link2 + "2", link2 + "3", link1 + "4"
        self.links = [
            link + ("0/24" if name == "ipv4" else "/64") for link in (link1, link2)
        ]
        self.network = network
        self.label = label
        # the labeled unicast network of r1
        self.labeled = labeled
        # what the policies ELSEWHERE name: at first an address of nobody here
        self.elsewhere = elsewhere

    def prefix(self, number):
        "The network of the router with this number."
        return self.network % number

    def settings(self, neighbor, table="vpn"):
        "Where r2 has the settings of the family for neighbor."
        return NEIGHBOR % (neighbor, "%s-%s" % (self.name, table))


FAMILIES = [
    Family(
        "ipv4",
        "10.0.1.",
        "10.0.2.",
        "10.%d.0.0/24",
        100,
        "10.11.0.0/24",
        "192.0.2.99",
    ),
    Family(
        "ipv6",
        "2001:db8:1::",
        "2001:db8:2::",
        "2001:db8:a%d::/48",
        160,
        "2001:db8:b1::/48",
        "2001:db8:99::1",
    ),
]


def setup_module(mod):
    "Start the four routers."
    tgen = Topogen({"s1": ("r1", "r2", "r4"), "s2": ("r2", "r3")}, mod.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, name, "frr.conf"), extra_daemons=[("bgpd", "--model")]
        )
    tgen.start_router()


def teardown_module():
    "Stop everything."
    get_topogen().stop_topology()


@pytest.fixture(name="gears")
def fixture_gears():
    "The routers, all of which run."
    tgen = get_topogen()
    for router in tgen.routers().values():
        down = router.check_router_running()
        if down:
            pytest.skip(down)
    return tgen.gears


@pytest.fixture(name="family", params=FAMILIES, ids=lambda family: family.name)
def fixture_family(request, gears):
    """A family whose routes have arrived. The settings of a case go with it:
    the next one starts with none."""
    family = request.param
    r2 = gears["r2"]
    for number in (1, 2, 3, 4):
        expect(partial(there, r2, family, number), count=90)
    # the session with each neighbor has brought what always goes out
    expect(partial(gets, gears["r3"], family, 2, family.r2), count=90)
    expect(partial(gets, gears["r1"], family, 2, family.r2_inside), count=90)
    expect(partial(gets, gears["r4"], family, 2, family.r2_inside), count=90)
    yield family
    own_address(r2, family, False)
    put(r2, family, family.r3, "export-policy", table=LABELED)
    for neighbor in (family.r1, family.r3, family.r4):
        for leaf in ("send-unchanged", "next-hop-self", "export-policy"):
            put(r2, family, neighbor, leaf)


def expect(func, count=30):
    "Poll func until it answers None, fail with its last answer."
    _, result = topotest.run_and_expect(func, None, count=count, wait=1)
    assert result is None, result


def put(r2, family, neighbor, leaf, value=None, table="vpn"):
    "Give the neighbor of r2 this value of leaf alone, or none."
    # pylint: disable=too-many-arguments,too-many-positional-arguments
    settings = family.settings(neighbor, table)
    edits = [("remove", "%s/%s" % (settings, leaf), None)]
    if value is not None:
        node = "frr-bgp:%s-%s" % (family.name, table)
        edits.append(("merge", settings, {node: {leaf: value}}))
    edits_ok(r2, edits)


def own_address(r2, family, present):
    "Give r2 the address that the policies ELSEWHERE name, or take it away."
    address = {"ipv4": "%s/32", "ipv6": "%s/128 nodad"}[family.name] % family.elsewhere
    if present:
        command = "add %s dev r2-eth1" % address
    else:
        # nothing to do is no error here
        command = "flush dev r2-eth1 to %s" % address.split()[0]
    r2.cmd_raises("ip -%s address %s" % (family.name[-1], command))


def entry(router, family, number):
    "What router shows about the network of a router."
    command = "show bgp %s %s json" % (family.safi, family.prefix(number))
    out = json.loads(router.vtysh_cmd(command))
    return out.get("%d:%d" % (number, number), {})


def there(router, family, number):
    "None when router has a valid path of the network, else what it has."
    paths = entry(router, family, number).get("paths", [])
    return None if any(path.get("valid") for path in paths) else paths or "no path"


def gets(router, family, number, next_hop):
    "None when router has the network with this next hop and the label of its maker."
    paths = entry(router, family, number).get("paths", [])
    seen = [
        ([hop["ip"] for hop in p["nexthops"]], p.get("remoteLabels")) for p in paths
    ]
    due = [([next_hop], [family.label + number])]
    return None if seen == due else {"seen": seen, "due": due}


def absent(router, family, number):
    "None when router has no path of the network."
    return entry(router, family, number).get("paths") or None


def withheld(r2, family, number, neighbor):
    """None when r2 says that neighbor does not get the network and why, in JSON
    and in the text."""
    shown = entry(r2, family, number)
    if neighbor in shown.get("advertisedTo", {}):
        return "sent: %s" % shown["advertisedTo"]
    if shown.get("notAdvertisedTo", {}).get(neighbor, {}).get("reason") != REASON:
        return shown
    command = "show bgp %s %s" % (family.safi, family.prefix(number))
    text = r2.vtysh_cmd(command)
    # the neighbors stand in the line behind the title
    _, _, kept = text.partition("Not advertised to peers:\n")
    if "%s (%s)" % (neighbor, REASON) not in kept.split("\n")[0]:
        return text
    return None


def sent(r2, family, number, neighbor):
    "None when r2 says that neighbor gets the network, and gives no reason."
    shown = entry(r2, family, number)
    if neighbor in shown.get("notAdvertisedTo", {}):
        return shown
    return None if neighbor in shown.get("advertisedTo", {}) else shown


def labeled(router, family):
    "What router shows about the labeled unicast network of r1."
    command = "show bgp %s %s %s json" % (family.name, LABELED, family.labeled)
    return json.loads(router.vtysh_cmd(command))


def label_of_r2(r2, family):
    "The label that r2 has bound to the labeled unicast network of r1."
    label = int(labeled(r2, family).get("localLabel", IMPLICIT_NULL))
    assert label > 15, labeled(r2, family)
    return label


def gets_labeled(r3, family, label):
    """None when r3 has the labeled unicast network of r1 with this label, and the
    next hop that the policy names."""
    paths = labeled(r3, family).get("paths", [])
    seen = [
        ([hop["ip"] for hop in p["nexthops"]], p.get("remoteLabels")) for p in paths
    ]
    due = [([family.elsewhere], [label])]
    return None if seen == due else {"seen": seen, "due": due}


def test_external_neighbor_gets_own_routes_alone(gears, family):
    """Without a setting this router is the next hop for an external neighbor: its
    own network goes out with its label, that of r1 does not."""
    r2, r3 = gears["r2"], gears["r3"]
    expect(partial(withheld, r2, family, 1, family.r3))
    assert absent(r3, family, 1) is None
    assert sent(r2, family, 2, family.r3) is None
    assert gets(r3, family, 2, family.r2) is None


def network_of_r1(r1, family, present):
    "Give r1 its VPN network, or take it away."
    vpn = vrf_xpath("default", "/frr-bgp:bgp/address-family/%s-vpn") % family.name
    key = {"administrator": 1, "assigned-number": 1, "prefix": family.prefix(1)}
    if present:
        route = dict(key, label=family.label + 1)
        data = {"frr-bgp:%s-vpn" % family.name: {"network": {"rd-as2": [route]}}}
        edits_ok(r1, [("merge", vpn, data)])
    else:
        keys = "".join("[%s='%s']" % item for item in key.items())
        edits_ok(r1, [("delete", "%s/network/rd-as2%s" % (vpn, keys), None)])


def in_one_group(r2, family, together):
    "None when r3 and r4 are in one update group, or in two, each named by its link."
    command = "show bgp %s update-groups json" % family.safi
    groups = json.loads(r2.vtysh_cmd(command)).get("default", {})
    links = []
    for group in groups.values():
        peers = [peer for sub in group["subGroup"] for peer in sub.get("peers", [])]
        if family.r3 in peers or family.r4 in peers:
            links.append(group.get("link"))
    due = [None] if together else sorted(family.links)
    return None if sorted(links, key=str) == due else groups


def test_next_hop_of_another_router_stays_on_its_link(gears, family):
    """An external neighbor reaches the next hop of a route itself where both are on
    one link: r4 gets the network of r1 as it is. r3 is on another link, for it r2
    would be the next hop, whose label the route does not have. The same the other way
    round: r1, an internal neighbor, gets the network of r4 and r3 does not."""
    r1, r2, r3, r4 = (gears[name] for name in ("r1", "r2", "r3", "r4"))
    expect(partial(gets, r4, family, 1, family.r1))
    assert sent(r2, family, 1, family.r4) is None
    for number in (1, 4):
        expect(partial(withheld, r2, family, number, family.r3))
        expect(partial(absent, r3, family, number))
    expect(partial(gets, r1, family, 4, family.r4))
    # what r2 made itself goes to both, with its address on the link of each
    assert gets(r3, family, 2, family.r2) is None
    assert gets(r4, family, 2, family.r2_inside) is None
    # Without the network of r1 both have the same routes, those of r2 alone. The
    # network comes back when r2 has nothing else to tell them apart by.
    network_of_r1(r1, family, False)
    try:
        for router in (r3, r4):
            expect(partial(absent, router, family, 1))
    finally:
        network_of_r1(r1, family, True)
    expect(partial(gets, r4, family, 1, family.r1))
    expect(partial(withheld, r2, family, 1, family.r3))
    expect(partial(absent, r3, family, 1))


def test_link_counts_where_it_decides(gears, family):
    """Two external neighbors on two links have an update group each. Where a setting
    says what the next hop is, for every route, they share one, and get the same."""
    r2, r3, r4 = gears["r2"], gears["r3"], gears["r4"]
    expect(partial(in_one_group, r2, family, False))
    for leaf, value, seen in (
        ("send-unchanged", {"next-hop": True}, partial(gets, next_hop=family.r1)),
        ("next-hop-self", {"enabled": True}, absent),
    ):
        for neighbor in (family.r3, family.r4):
            put(r2, family, neighbor, leaf, value)
        expect(partial(in_one_group, r2, family, True))
        for router in (r3, r4):
            expect(partial(seen, router, family, 1))
        for neighbor in (family.r3, family.r4):
            put(r2, family, neighbor, leaf)
        expect(partial(in_one_group, r2, family, False))
        expect(partial(absent, r3, family, 1))
        expect(partial(gets, r4, family, 1, family.r1))


def test_next_hop_unchanged_lets_it_out(gears, family):
    """With the next hop left as it is the route goes out, with the label of r1.
    Without the setting it is withdrawn, with it again it comes back. Nobody
    clears a session."""
    r2, r3 = gears["r2"], gears["r3"]
    for _ in range(2):
        put(r2, family, family.r3, "send-unchanged", {"next-hop": True})
        expect(partial(gets, r3, family, 1, family.r1))
        assert sent(r2, family, 1, family.r3) is None
        put(r2, family, family.r3, "send-unchanged", {"next-hop": False})
        expect(partial(absent, r3, family, 1))
        assert withheld(r2, family, 1, family.r3) is None


def test_policy_names_the_next_hop(gears, family):
    """The words of a policy: the next hop of the route and the address of another
    router take the label along, an address of this router does not."""
    r2, r3 = gears["r2"], gears["r3"]
    kind = family.name[-1]
    for name, next_hop in (
        ("UNCHANGED", family.r1),
        ("THIS-ROUTER-" + kind, None),
        ("ELSEWHERE-" + kind, family.elsewhere),
        ("THIS-ROUTER-" + kind, None),
        ("UNCHANGED", family.r1),
    ):
        put(r2, family, family.r3, "export-policy", [name])
        if next_hop:
            expect(partial(gets, r3, family, 1, next_hop))
            assert sent(r2, family, 1, family.r3) is None
        else:
            expect(partial(absent, r3, family, 1))
            assert withheld(r2, family, 1, family.r3) is None


def test_named_address_comes_and_goes(gears, family):
    """The address that a policy names is one of another router first: both routes go
    out beside it with the label of r1, as the policy says. Then it is an address of
    r2: the labeled unicast route has the label of r2, and the VPN route, for which
    r2 has none, is withdrawn. When r2 loses the address all is as it was. No route
    changes and nobody clears a session."""
    r2, r3 = gears["r2"], gears["r3"]
    policy = ["ELSEWHERE-" + family.name[-1]]
    put(r2, family, family.r3, "export-policy", policy)
    put(r2, family, family.r3, "export-policy", policy, table=LABELED)
    expect(partial(gets, r3, family, 1, family.elsewhere))
    expect(partial(gets_labeled, r3, family, IMPLICIT_NULL))
    here = label_of_r2(r2, family)
    for _ in range(2):
        own_address(r2, family, True)
        expect(partial(gets_labeled, r3, family, here))
        expect(partial(absent, r3, family, 1))
        assert withheld(r2, family, 1, family.r3) is None
        own_address(r2, family, False)
        expect(partial(gets_labeled, r3, family, IMPLICIT_NULL))
        expect(partial(gets, r3, family, 1, family.elsewhere))
        assert sent(r2, family, 1, family.r3) is None


def test_next_hop_self_to_an_internal_neighbor(gears, family):
    """A route of the external neighbor goes to r1 as it is. With next-hop-self it
    is withdrawn, and the network of r2 stays."""
    r1, r2 = gears["r1"], gears["r2"]
    expect(partial(gets, r1, family, 3, family.r3))
    assert sent(r2, family, 3, family.r1) is None
    put(r2, family, family.r1, "next-hop-self", {"enabled": True})
    expect(partial(absent, r1, family, 3))
    assert withheld(r2, family, 3, family.r1) is None
    assert gets(r1, family, 2, family.r2_inside) is None
    put(r2, family, family.r1, "next-hop-self", {"enabled": False})
    expect(partial(gets, r1, family, 3, family.r3))


def test_several_paths_in_the_other_family(gears, family):
    """r3 gets all paths of the other family, on its session of its own. There the show
    says at each path who gets it. In this family it says it once for the network, as
    before: each family is shown by its own setting."""
    r2, r3 = gears["r2"], gears["r3"]
    (other,) = [one for one in FAMILIES if one is not family]

    def at_the_path():
        shown = entry(r2, other, 2)
        told = [other.r3 in path.get("advertisedTo", {}) for path in shown["paths"]]
        return None if told == [True] and "advertisedTo" not in shown else shown

    put(r2, other, other.r3, "addpath", {"send": "all"})
    try:
        expect(at_the_path, count=90)
        text = r2.vtysh_cmd("show bgp %s %s" % (other.safi, other.prefix(2)))
        assert "Not advertised to any peer" not in text, text
        assert other.r3 in text.split("Advertised to:")[1].splitlines()[0], text
        assert sent(r2, family, 2, family.r3) is None
        assert withheld(r2, family, 1, family.r3) is None
    finally:
        put(r2, other, other.r3, "addpath")
    expect(partial(sent, r2, other, 2, other.r3), count=90)
    assert gets(r3, family, 2, family.r2) is None


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
