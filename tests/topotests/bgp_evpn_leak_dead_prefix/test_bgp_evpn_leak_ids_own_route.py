#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Own routes and leaked copies in a fabric with a route reflector (own_route.py), where
each tenant has a domain id of D-PATH (RFC 10039), also with both tenants on all three
leaves. The prefix is one of s. In whatever order the routes come s goes by its own
route, and t by the copy that its own leaf leaked: what t hears from another leaf is
such a copy too. Neither shares its load.

The LAN of leaf3 is in s, and leaf1 and leaf2 leak it to t. Without ids each of the two
hears the copy of the other one. They can announce and withdraw it in step for ever,
or rest with a load shared between the way to leaf3 and the way to each other, where
some flows go round, and then the LAN stays when it is withdrawn. With ids they settle,
every flow arrives, and the LAN goes.
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from bgp_evpn_leak_dead_prefix import fabric, own_route

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

PAIRS = ("everywhere-disable", "at-leaf1", "at-leaf2", "everywhere")
FABRIC = fabric.Fabric("reflector", PAIRS, ids="all")

# the prefixes come for the first time, again on one leaf and on both leaves that can
# follow each other, from their origin, and to all leaves at once from the reflector,
# which is what most often sets off a round without end where there are no ids
AT_REFLECTOR = ("reflector-1", "reflector-2", "reflector-3", "reflector-4")
CHANGES = ("come", "reset", "reset-both", "again") + AT_REFLECTOR
SETTLED_BY = 30
LEAKING = ("leaf1", "leaf2")
SOURCES = range(1, 17)


def from_t(pair, leaf, family, host):
    "An address of a network that t has at a leaf that leaks."
    n, k = 100 + fabric.NUMBER[pair], 41 + LEAKING.index(leaf)
    if family == "ipv4":
        return "10.%d.%d.%d" % (n, k, host)
    return "2001:db8:%d:%d::%d" % (n, k, host)


def networks_of_t(tgen):
    for leaf in LEAKING:
        commands = []
        for pair in PAIRS:
            name = "from%d" % fabric.NUMBER[pair]
            commands += [
                "ip link add %s type dummy" % name,
                "ip link set %s master %s" % (name, fabric.vrf(pair, "t")),
                "ip link set %s up" % name,
            ]
            for host in SOURCES:
                commands += [
                    "ip addr add %s/24 dev %s"
                    % (from_t(pair, leaf, "ipv4", host), name),
                    "ip addr add %s/64 dev %s nodad"
                    % (from_t(pair, leaf, "ipv6", host), name),
                ]
        fabric.shell_all(tgen.gears[leaf], commands)


def setup_module(mod):
    if not topotest.platform_has_vrf() or not topotest.platform_has_evpn():
        pytest.skip("platform does not support VRF or EVPN")
    tgen = Topogen(FABRIC.build, mod.__name__)
    tgen.start_topology()
    FABRIC.start(tgen)
    networks_of_t(tgen)


def teardown_module(_mod):
    get_topogen().stop_topology()


@pytest.fixture(name="settled", scope="module")
def fixture_settled():
    """How long UPDATE messages go on after each change, from when every tenant has its
    prefixes, None: as long as was looked."""
    tgen = get_topogen()
    out = {}
    for change in CHANGES:
        if change == "again":
            FABRIC.withdraw(tgen)
            assert fabric.quiet(tgen, FABRIC), "updates go on"
            FABRIC.give_back(tgen)
        elif change in AT_REFLECTOR:
            tgen.gears[fabric.MIDDLE].vtysh_cmd("clear bgp *")
        elif change != "come":
            for leaf in LEAKING[: 2 if change == "reset-both" else 1]:
                tgen.gears[leaf].vtysh_cmd("clear bgp *")
        lacking = fabric.all_there(tgen, FABRIC)
        assert not lacking, "the prefix never came: %s" % lacking
        begin = time.monotonic()
        quiet = fabric.quiet(tgen, FABRIC)
        out[change] = time.monotonic() - begin if quiet else None
    return out


@pytest.mark.parametrize("change", CHANGES)
def test_updates_end(settled, record_property, change):
    record_property("settled", str(settled[change]))
    assert settled[change] is not None, "updates go on"
    assert settled[change] < SETTLED_BY


@pytest.fixture(name="seen", scope="module")
def fixture_seen(settled):
    assert settled
    return own_route.seen_in_every_step(get_topogen(), FABRIC)


@pytest.mark.parametrize("family", fabric.FAMILIES)
@pytest.mark.parametrize("pair", PAIRS)
@pytest.mark.parametrize("step", own_route.STEPS)
def test_the_copy_of_the_leaf_itself_is_best_in_t(seen, step, pair, family):
    copies = {
        place: own_route.copy_is_best(seen[step], pair, family, place)
        for place in own_route.places(pair)
    }
    assert copies == {place: place[1] == "t" for place in own_route.places(pair)}


@pytest.mark.parametrize("family", fabric.FAMILIES)
@pytest.mark.parametrize("pair", PAIRS)
@pytest.mark.parametrize("step", own_route.STEPS)
def test_every_tenant_goes_by_s_alone(seen, step, pair, family):
    there = seen[step]["there"]
    ways = {
        (leaf, side): fabric.tenants_on_the_way(
            pair, there["%s %s %s %s" % (pair, family, leaf, side)]
        )
        for leaf, side in own_route.places(pair)
    }
    assert ways == {place: {"s"} for place in own_route.places(pair)}


@pytest.mark.parametrize("family", fabric.FAMILIES)
@pytest.mark.parametrize("pair", PAIRS)
@pytest.mark.parametrize("step", own_route.STEPS)
def test_answers_have_one_way(seen, step, pair, family):
    own_route.answers_have_one_way(FABRIC, seen[step], pair, family)


@pytest.mark.parametrize("family", fabric.FAMILIES)
@pytest.mark.parametrize("pair", PAIRS)
@pytest.mark.parametrize("step", own_route.STEPS)
def test_hosts_reach_it(seen, step, pair, family):
    own_route.hosts_reach_it(seen[step], pair, family)


#
# the LAN of leaf3, which is in s: when all is at rest, and when it goes
#


def lan_of_leaf3(pair, family):
    return fabric.lan_prefix(pair, "leaf3", family)


def lost_flows(tgen, pair, family, leaf):
    "The addresses of t at leaf that have no answer from the host behind leaf3."
    script = "".join(
        "ping -%s -c 2 -i 0.2 -W 1 -I %s -I %s %s >/dev/null || echo %s\n"
        % (
            family[-1],
            fabric.vrf(pair, "t"),
            source,
            fabric.lan(pair, "leaf3", family, 2),
            source,
        )
        for source in (from_t(pair, leaf, family, host) for host in SOURCES)
    )
    return tgen.gears[leaf].net.cmd_status(script, warn=False)[1].split()


def who_has(tgen):
    """The tenants that have the LAN of leaf3, in BGP or in the kernel, by pair and
    family. Nothing for a LAN that nobody has."""
    ways = fabric.kernel_ways(tgen, FABRIC, lan_of_leaf3)
    found = {}
    for leaf in fabric.LEAVES:
        for family in fabric.FAMILIES:
            shown = fabric.show(tgen.gears[leaf], "bgp vrf all %s unicast" % family)
            for pair in PAIRS:
                for side in fabric.sides(pair, leaf):
                    routes = shown.get(fabric.vrf(pair, side), {}).get("routes", {})
                    if (
                        lan_of_leaf3(pair, family) in routes
                        or ways["%s %s %s %s" % (pair, family, leaf, side)]
                    ):
                        found.setdefault((pair, family), set()).add((leaf, side))
    return found


@pytest.fixture(name="lan", scope="module")
def fixture_lan(seen):
    """The ways to the LAN of leaf3 and the flows that are lost, then who has it 30 s
    after it went, and how long UPDATE messages went on."""
    assert seen
    tgen = get_topogen()
    out = {"ways": fabric.kernel_ways(tgen, FABRIC, lan_of_leaf3)}
    out["lost"] = {
        (pair, family, leaf): lost_flows(tgen, pair, family, leaf)
        for pair in PAIRS
        for family in fabric.FAMILIES
        for leaf in LEAKING
    }
    out["had"] = who_has(tgen)
    begin = time.monotonic()
    fabric.shell_all(
        tgen.gears["leaf3"],
        ["ip link set lan%d down" % fabric.NUMBER[pair] for pair in PAIRS],
    )
    _, out["left"] = topotest.run_and_expect(
        lambda: who_has(tgen), {}, count=SETTLED_BY, wait=1
    )
    out["gone"] = time.monotonic() - begin
    out["quiet"] = fabric.quiet(tgen, FABRIC)
    return out


@pytest.mark.parametrize("family", fabric.FAMILIES)
@pytest.mark.parametrize("pair", PAIRS)
def test_the_way_leads_to_the_origin_alone(lan, pair, family):
    "s sends to leaf3, and t sends into s: neither to the other leaf that leaks."
    ways = {}
    for leaf in LEAKING:
        for side in "st":
            hops = lan["ways"]["%s %s %s %s" % (pair, family, leaf, side)]
            ways[(leaf, side)] = [
                (gateway and gateway.replace("::ffff:", ""), device)
                for gateway, device in hops
            ]
    into_s = "br%d" % fabric.vni(pair, "s")
    due = {}
    for leaf in LEAKING:
        due[(leaf, "s")] = [(fabric.ADDRESS["leaf3"], into_s)]
        due[(leaf, "t")] = [(None, fabric.vrf(pair, "s"))]
    assert ways == due


@pytest.mark.parametrize("family", fabric.FAMILIES)
@pytest.mark.parametrize("pair", PAIRS)
def test_every_flow_arrives(lan, pair, family):
    lost = {leaf: lan["lost"][(pair, family, leaf)] for leaf in LEAKING}
    assert lost == {leaf: [] for leaf in LEAKING}


@pytest.mark.parametrize("family", fabric.FAMILIES)
@pytest.mark.parametrize("pair", PAIRS)
def test_the_lan_goes(lan, record_property, pair, family):
    record_property("gone", str(lan["gone"]))
    assert {("leaf1", "t"), ("leaf2", "t")} <= lan["had"][(pair, family)]
    assert not lan["left"].get((pair, family), set())
    assert lan["gone"] < SETTLED_BY
    assert lan["quiet"], "updates go on"
