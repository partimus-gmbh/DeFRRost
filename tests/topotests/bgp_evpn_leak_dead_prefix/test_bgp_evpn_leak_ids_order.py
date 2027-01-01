#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Domain ids on all leaves of an iBGP fabric with a route reflector: which route a tenant
uses, its own one or one that leaked into it, and that it is the same one behind every
change.

- borders: the prefix is one of s, and leaf1 and leaf2 both leak it to t. Each of the two
  uses its own copy: the one of the other leaf has passed a domain when it comes. leaf4,
  with t alone, hears both with one domain each and shares the load.
- both-have-it: s has the prefix at leaf3 and t at leaf4. No domain counts on leaf1
  and leaf2, and the router ID decides for the route of s. In s that is its own, which is
  used alone. In t it is the leaked one, and the own one shares the load with it.
- s-has-it-longer: each tenant has the prefix from a router of a customer, s with the
  longer AS path. s uses the route of t, also on the leaf that has both routers.
- The last two with "lower", where every leak gives a lower local preference: each
  tenant uses its own.
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.policy_statements import entry, statement
from lib.topogen import Topogen, get_topogen
from bgp_evpn_leak_dead_prefix import customers, fabric

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

PAIRS = (
    "borders",
    "both-have-it",
    "both-have-it-lower",
    "s-has-it-longer",
    "s-has-it-longer-lower",
)
SETTLED_BY = 30
# a route of the tenant at this leaf itself, and one of the other tenant of this leaf
HERE, OTHER = "here", "other tenant"
ALONE = {
    ("leaf1", "s"): {"leaf3"},
    ("leaf2", "s"): {"leaf3"},
    ("leaf3", "s"): {HERE},
}
OWN = {
    (leaf, side): {HERE if leaf == "leaf1" else "leaf1"}
    for leaf in ("leaf1", "leaf2", "leaf3")
    for side in "st"
}
DUE = {
    "borders": {
        **ALONE,
        ("leaf1", "t"): {OTHER},
        ("leaf2", "t"): {OTHER},
        ("leaf4", "t"): {"leaf1", "leaf2"},
    },
    "both-have-it": {
        **ALONE,
        ("leaf1", "t"): {OTHER, "leaf4"},
        ("leaf2", "t"): {OTHER, "leaf4"},
        ("leaf4", "t"): {HERE},
    },
    "both-have-it-lower": {
        **ALONE,
        ("leaf1", "t"): {"leaf4"},
        ("leaf2", "t"): {"leaf4"},
        ("leaf4", "t"): {HERE},
    },
    "s-has-it-longer": {
        place: {OTHER} if place[1] == "s" else ways for place, ways in OWN.items()
    },
    "s-has-it-longer-lower": OWN,
}


class Order(customers.Customers):
    "The prefix of a pair is one of t as well, at the leaf origin_of_t."

    @staticmethod
    def net_of_t(pair):
        name = "netof%d" % fabric.NUMBER[pair]
        return [
            "ip link add %s type dummy" % name,
            "ip link set %s master %s" % (name, fabric.vrf(pair, "t")),
            "ip link set %s up" % name,
            "ip addr add %s/24 dev %s" % (fabric.inside(pair, "ipv4"), name),
            "ip addr add %s/64 dev %s nodad" % (fabric.inside(pair, "ipv6"), name),
        ]

    def having(self, leaf):
        return [p for p in self.pairs if fabric.setting(p, "origin_of_t") == leaf]

    def devices(self, leaf):
        out = super().devices(leaf)
        for pair in self.having(leaf):
            out += self.net_of_t(pair)
        return out

    def t_loses_it(self, tgen):
        for leaf in fabric.LEAVES:
            gone = ["ip link del netof%d" % fabric.NUMBER[p] for p in self.having(leaf)]
            fabric.shell_all(tgen.gears[leaf], gone)

    def t_has_it(self, tgen):
        for leaf in fabric.LEAVES:
            commands = [c for p in self.having(leaf) for c in self.net_of_t(p)]
            fabric.shell_all(tgen.gears[leaf], commands)

    def policies(self, node):
        if node == fabric.MIDDLE:
            return []
        lower = entry(10, {}, {"local-preference": {"set": 50}})
        return [dict(statement(fabric.LOWER, lower))]


FABRIC = Order(PAIRS, ids="all", kind="reflector")


def setup_module(mod):
    if not topotest.platform_has_vrf() or not topotest.platform_has_evpn():
        pytest.skip("platform does not support VRF or EVPN")
    tgen = Topogen(FABRIC.build, mod.__name__)
    tgen.start_topology()
    FABRIC.start(tgen)


def teardown_module(_mod):
    FABRIC.stop()
    get_topogen().stop_topology()


#
# the changes
#


def clear(*nodes):
    def change(tgen):
        for node in nodes:
            tgen.gears[node].vtysh_cmd("clear bgp *")

    return change


def away_and_back(first, second):
    "The prefix goes in both tenants and comes back in first, and then in second."

    def change(tgen):
        FABRIC.withdraw(tgen)
        FABRIC.t_loses_it(tgen)
        assert fabric.quiet(tgen, FABRIC), "updates go on"
        for side in (first, second):
            if side == "s":
                FABRIC.give_back(tgen)
            else:
                FABRIC.t_has_it(tgen)

    return change


def router_away_and_back(side):
    "The customer's router of a tenant goes, and comes back when all is quiet."

    def change(tgen):
        pairs = [pair for pair, at in FABRIC.routers() if at == side]
        for pair in pairs:
            FABRIC.link_of(tgen, pair, side, "down")
        FABRIC.settled(tgen, [(pair, side) for pair in pairs])
        for pair in pairs:
            FABRIC.link_of(tgen, pair, side, "up")
        FABRIC.settled(tgen)

    return change


CHANGES = {
    "come": clear(),
    "reset-leaf1": clear("leaf1"),
    "reset-leaf2": clear("leaf2"),
    "reset-both": clear("leaf1", "leaf2"),
    "reset-origins": clear("leaf3", "leaf4"),
    "reflector-1": clear(fabric.MIDDLE),
    "reflector-2": clear(fabric.MIDDLE),
    "reflector-3": clear(fabric.MIDDLE),
    "back-s-first": away_and_back("s", "t"),
    "back-t-first": away_and_back("t", "s"),
    "router-of-s": router_away_and_back("s"),
    "router-of-t": router_away_and_back("t"),
}


def way(pair, side, hop):
    "What a next hop of the kernel, its gateway and its device, leads to."
    gateway, device = hop
    if device in (
        fabric.vrf(pair, "ts"["st".index(side)]),
        "l" + customers.router(pair, "ts"["st".index(side)]),
    ):
        return OTHER
    if device == "br%d" % fabric.vni(pair, side):
        address = gateway.replace("::ffff:", "")
        return {v: k for k, v in fabric.ADDRESS.items()}.get(address, gateway)
    return HERE


def ways(tgen):
    "pair, family -> leaf, side -> where its packets to the prefix go."
    out = {}
    for pair in PAIRS:
        for family in fabric.FAMILIES:
            out[(pair, family)] = {
                (leaf, side): {
                    way(pair, side, hop)
                    for hop in FABRIC.kernel(
                        tgen,
                        leaf,
                        fabric.vrf(pair, side),
                        family,
                        fabric.prefix(pair, family),
                    )
                }
                for leaf, side in DUE[pair]
            }
    return out


@pytest.fixture(name="seen", scope="module")
def fixture_seen():
    """Behind each change: the ways when they are the ones that are due, or after the
    time for that, whether UPDATE messages end, and the ways then."""
    tgen = get_topogen()
    due = {(p, f): DUE[p] for p in PAIRS for f in fabric.FAMILIES}
    FABRIC.settled(tgen)
    out = {}
    for name, change in CHANGES.items():
        change(tgen)
        begin = time.monotonic()
        topotest.run_and_expect(lambda: ways(tgen), due, count=SETTLED_BY, wait=1)
        quiet = fabric.quiet(tgen, FABRIC)
        out[name] = {
            "quiet": quiet,
            "ways": ways(tgen),
            "seconds": time.monotonic() - begin,
        }
    return out


@pytest.mark.parametrize("change", CHANGES)
def test_updates_end(seen, record_property, change):
    record_property("seconds", str(seen[change]["seconds"]))
    assert seen[change]["quiet"], "updates go on"


@pytest.mark.parametrize("family", fabric.FAMILIES)
@pytest.mark.parametrize("pair", PAIRS)
@pytest.mark.parametrize("change", CHANGES)
def test_tenants_use_the_same_routes(seen, change, pair, family):
    assert seen[change]["ways"][(pair, family)] == DUE[pair]


@pytest.mark.parametrize("family", fabric.FAMILIES)
@pytest.mark.parametrize("pair", ("borders", "both-have-it", "both-have-it-lower"))
def test_hosts_reach_it(seen, pair, family):
    assert seen
    lost = []
    for leaf, side in FABRIC.hosts(pair):
        command = "ping -%s -c 3 -i 0.2 -W 1 -I %s %s" % (
            family[-1],
            customers.host(pair, side),
            fabric.inside(pair, family),
        )
        if get_topogen().gears[leaf].net.cmd_status(command, warn=False)[0]:
            lost.append((leaf, side))
    assert not lost
