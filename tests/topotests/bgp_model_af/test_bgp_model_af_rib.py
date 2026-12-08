#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The settings of a family that reach r1's zebra in a model bgpd:

- distance: r2's 10.0.1.0/24 (eBGP) and r4's 10.0.2.0/24 (iBGP) with the
  distance of each value, the defaults written (bgpd holds them as unset,
  as after the classic `no distance bgp`), unset.
- prefer-global-next-hop: r2's 2001:db8:99::/64, which comes with a global
  and a link-local next hop, is installed by the link-local one unset and
  false, by the global one true. In IPv6 multicast and in a view, where no
  route shows it, bgpd's state.
- The tree reached live is the one of a cold start (same_tree()).
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from af_lib import commit_top
from scalars_lib import (
    EBGP,
    IBGP,
    R2_V6,
    V6,
    commit,
    distance_is,
    family,
    family_lines,
    lines_are,
    next_hops,
    r2_routes,
    remove,
    same_tree,
    start,
    up,
    wait_for,
    zebra_route,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

NAMES = ("r1", "r2", "r4")
V4 = "address-family ipv4 unicast"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, NAMES)
    yield tgen
    tgen.stop_topology()


def distance(data):
    return family("ipv4-unicast", {"distance": data})


def test_the_sessions_come_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    up(tgen, NAMES)
    r1 = tgen.gears["r1"]
    wait_for(distance_is(r1, EBGP, 20), "r2's route with the eBGP default")
    wait_for(distance_is(r1, IBGP, 200), "r4's route with the iBGP default")
    wait_for(lambda: None if zebra_route(r1, V6) else "no %s" % V6, "r2's IPv6 route")


def test_distance_per_value(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit(r1, distance({"external": 30}))
    wait_for(distance_is(r1, EBGP, 30), "external 30")
    wait_for(distance_is(r1, IBGP, 200), "external 30 leaves internal")
    wait_for(lines_are(r1, V4, ["distance bgp 30 200 200"], "distance"), "in bgpd")
    commit(r1, distance({"internal": 150}))
    wait_for(distance_is(r1, IBGP, 150), "internal 150")
    wait_for(distance_is(r1, EBGP, 30), "internal 150 leaves external")
    # local has no route here: bgpd's state
    commit(r1, distance({"local": 100}))
    wait_for(lines_are(r1, V4, ["distance bgp 30 150 100"], "distance"), "local 100")


def test_distance_defaults_written_and_unset(tgen):
    "The three defaults written: bgpd holds no distance, as unset."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit(r1, distance({"external": 20, "internal": 200, "local": 200}))
    wait_for(distance_is(r1, EBGP, 20), "external written 20")
    wait_for(distance_is(r1, IBGP, 200), "internal written 200")
    wait_for(lines_are(r1, V4, [], "distance"), "the defaults written in bgpd")
    commit(r1, distance({"external": 40}))
    wait_for(distance_is(r1, EBGP, 40), "external 40")
    remove(r1, "ipv4-unicast/distance")
    wait_for(distance_is(r1, EBGP, 20), "distance unset")
    wait_for(distance_is(r1, IBGP, 200), "distance unset, iBGP")
    wait_for(lines_are(r1, V4, [], "distance"), "unset in bgpd")


def v6_hop_is_global(router, want):
    """A check: r2's IPv6 route is installed in router's zebra by its
    global next hop (want True) or by its link-local one (want False)."""

    def check():
        hops = next_hops(router, V6)
        if len(hops) != 1:
            return "%s: next hops %s" % (V6, hops)
        if (hops[0] == R2_V6) == want:
            return None
        return "%s: next hop %s" % (V6, hops[0])

    return check


def test_prefer_global_on_off_unset(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    wait_for(v6_hop_is_global(r1, False), "unset: the link-local next hop")
    commit(r1, family("ipv6-unicast", {"prefer-global-next-hop": True}))
    wait_for(v6_hop_is_global(r1, True), "true: the global next hop")
    commit(r1, family("ipv6-unicast", {"prefer-global-next-hop": False}))
    wait_for(v6_hop_is_global(r1, False), "false: the link-local next hop")
    commit(r1, family("ipv6-unicast", {"prefer-global-next-hop": True}))
    wait_for(v6_hop_is_global(r1, True), "true again")
    remove(r1, "ipv6-unicast/prefer-global-next-hop")
    wait_for(v6_hop_is_global(r1, False), "unset again: the link-local next hop")


def test_prefer_global_in_multicast_and_a_view(tgen):
    "No route shows these: bgpd's state, on, off and unset."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    v6m = "address-family ipv6 multicast"
    line = ["nexthop prefer-global"]
    commit(r1, family("ipv6-multicast", {"prefer-global-next-hop": True}))
    wait_for(lines_are(r1, v6m, line, "nexthop"), "multicast true")
    commit(r1, family("ipv6-multicast", {"prefer-global-next-hop": False}))
    wait_for(lines_are(r1, v6m, [], "nexthop"), "multicast false")
    commit(r1, family("ipv6-multicast", {"prefer-global-next-hop": True}))
    remove(r1, "ipv6-multicast/prefer-global-next-hop")
    wait_for(lines_are(r1, v6m, [], "nexthop"), "multicast unset")

    view = "router bgp 65010 view v1"
    v6u = "address-family ipv6 unicast"
    data = {"name": "v1", "autonomous-system": 65010}
    data.update(family("ipv6-unicast", {"prefer-global-next-hop": True}))
    commit_top(r1, {"view": [data]})
    wait_for(lines_are(r1, v6u, line, "nexthop", view), "the view true")
    data.update(family("ipv6-unicast", {"prefer-global-next-hop": False}))
    commit_top(r1, {"view": [data]})
    wait_for(lines_are(r1, v6u, [], "nexthop", view), "the view false")
    # the base instance keeps its own value
    wait_for(v6_hop_is_global(r1, False), "the base instance unset")


def observe_rib(tgen):
    "What the settings drive: r1's zebra, r2's routes from r1, bgpd's lines."
    r1 = tgen.gears["r1"]
    return {
        "ebgp": zebra_route(r1, EBGP).get("distance"),
        "ibgp": zebra_route(r1, IBGP).get("distance"),
        "v6": next_hops(r1, V6),
        "r2": r2_routes(tgen.gears["r2"], [IBGP]),
        "lines": [
            l
            for l in family_lines(r1, V4)
            if l.startswith("distance") or l.startswith("nexthop")
        ],
    }


def test_the_same_tree_after_a_cold_start(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit(r1, distance({"external": 30, "internal": 150, "local": 100}))
    commit(r1, family("ipv6-unicast", {"prefer-global-next-hop": True}))
    wait_for(distance_is(r1, EBGP, 30), "external 30")
    wait_for(distance_is(r1, IBGP, 150), "internal 150")
    wait_for(v6_hop_is_global(r1, True), "the global next hop")
    same_tree(tgen, lambda: observe_rib(tgen), "distance and prefer-global", NAMES)
