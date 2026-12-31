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

    r1 (AS 65001) ---- r2 (AS 65001) ---- r3 (AS 65003)
       10.0.1.0/24, 2001:db8:1::/64
                          10.0.2.0/24, 2001:db8:2::/64

r2 is under test. Each router has a VPN network of each family, with a label.
The IPv4 VPN runs over the IPv4 sessions, the IPv6 VPN over the IPv6 ones.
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


class Family:
    "The addresses and the networks of one VPN family."

    def __init__(self, name, link1, link2, network, label):
        self.name = name
        self.safi = "%s vpn" % name
        self.r1, self.r2_inside = link1 + "1", link1 + "2"
        self.r2, self.r3 = link2 + "2", link2 + "3"
        self.network = network
        self.label = label

    def prefix(self, number):
        "The network of the router with this number."
        return self.network % number

    def settings(self, neighbor):
        "Where r2 has the settings of the family for neighbor."
        return NEIGHBOR % (neighbor, "%s-vpn" % self.name)


FAMILIES = [
    Family("ipv4", "10.0.1.", "10.0.2.", "10.%d.0.0/24", 100),
    Family("ipv6", "2001:db8:1::", "2001:db8:2::", "2001:db8:a%d::/48", 160),
]


def setup_module(mod):
    "Start the three routers."
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r2", "r3")}, mod.__name__)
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
    for number in (1, 2, 3):
        expect(partial(there, r2, family, number), count=90)
    # the session with each neighbor has brought what always goes out
    expect(partial(gets, gears["r3"], family, 2, family.r2), count=90)
    expect(partial(gets, gears["r1"], family, 2, family.r2_inside), count=90)
    yield family
    for neighbor in (family.r1, family.r3):
        for leaf in ("send-unchanged", "next-hop-self", "export-policy"):
            put(r2, family, neighbor, leaf)


def expect(func, count=30):
    "Poll func until it answers None, fail with its last answer."
    _, result = topotest.run_and_expect(func, None, count=count, wait=1)
    assert result is None, result


def put(r2, family, neighbor, leaf, value=None):
    "Give the neighbor of r2 this value of leaf alone, or none."
    settings = family.settings(neighbor)
    edits = [("remove", "%s/%s" % (settings, leaf), None)]
    if value is not None:
        node = "frr-bgp:%s-vpn" % family.name
        edits.append(("merge", settings, {node: {leaf: value}}))
    edits_ok(r2, edits)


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
    if "Not advertised to peers:\n  %s (%s)" % (neighbor, REASON) not in text:
        return text
    return None


def sent(r2, family, number, neighbor):
    "None when r2 says that neighbor gets the network, and gives no reason."
    shown = entry(r2, family, number)
    if neighbor in shown.get("notAdvertisedTo", {}):
        return shown
    return None if neighbor in shown.get("advertisedTo", {}) else shown


def test_external_neighbor_gets_own_routes_alone(gears, family):
    """Without a setting this router is the next hop for an external neighbor: its
    own network goes out with its label, that of r1 does not."""
    r2, r3 = gears["r2"], gears["r3"]
    expect(partial(withheld, r2, family, 1, family.r3))
    assert absent(r3, family, 1) is None
    assert sent(r2, family, 2, family.r3) is None
    assert gets(r3, family, 2, family.r2) is None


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
    elsewhere = {"4": "192.0.2.99", "6": "2001:db8:99::1"}[kind]
    for name, next_hop in (
        ("UNCHANGED", family.r1),
        ("THIS-ROUTER-" + kind, None),
        ("ELSEWHERE-" + kind, elsewhere),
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


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
