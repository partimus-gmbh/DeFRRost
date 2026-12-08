#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
allow-own-as of a neighbor that is in IPv4 labeled unicast only (the unicast
slot).

r2 (classic, AS 65002) exchanges IPv4 labeled unicast only with r1 and
sends it 203.0.113.0/24 with r1's AS 65001 once in its AS_PATH ("65002
65001"). bgpd receives a labeled unicast route into unicast and reads
allow-own-as there (bgp_update()): the owner writes the leaf of
ipv4-labeled-unicast into the unicast slot, and asks r2 for its labeled
unicast routes again.

- No allow-own-as: r1 refuses the path as an AS_PATH loop.
- allow-own-as 1 in ipv4-labeled-unicast: r1 takes the path, r2's session
  stays (r2 refreshes its routes on r1's ROUTE-REFRESH).
- Removed: r1 refuses it again, the session stays.
- allow-own-as 1 again, then the tree from a cold start (same_tree()).
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from neighbor_af_lib import (
    R1,
    R2,
    after_change,
    backend,
    bgp_set,
    classic,
    established,
    loads_ok,
    neighbor,
    path_from,
    policy,
    put,
    same_tree,
    session,
    tree_of,
    wait_for,
    start,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PREFIX = "203.0.113.0/24"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def tree(allow_own_as=None):
    "r1's tree: r2 in IPv4 labeled unicast only, with allow-own-as there."
    labeled = {"admin-state": "enable"}
    if allow_own_as is not None:
        labeled["allow-own-as"] = allow_own_as
    return tree_of(
        [
            {
                "address": R2,
                "remote-as": 65002,
                "address-family": {
                    "ipv4-unicast": {"admin-state": "disable"},
                    "ipv4-labeled-unicast": labeled,
                },
            }
        ]
    )


def taken(r1, present):
    "A check: r1 has PREFIX from r2 (present) or not."

    def check():
        has = path_from(r1, PREFIX, R2) is not None
        if has == present:
            return None
        return "r1 %s %s from r2" % ("lacks" if present else "still has", PREFIX)

    return check


def loops(r1):
    "How many routes of r2 r1 refused for its own AS in their AS_PATH."
    return neighbor(r1, R2).get("prefixStats", {}).get("aspathLoop", 0)


def test_the_route_comes(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    wait_for(backend(r1), "bgpd is no backend of mgmtd")
    prepend = [bgp_set("as-path-prepend", "prepend-as-path", "65001")]
    policy(
        r2,
        [
            {
                "name": "OWN",
                "entry": [{"sequence": 10, "action": "permit", "set-action": prepend}],
            }
        ],
    )
    classic(
        r2,
        "router bgp 65002\n"
        " no bgp ebgp-requires-policy\n"
        " no bgp network import-check\n"
        " no bgp default ipv4-unicast\n"
        " neighbor %s remote-as 65001\n"
        " neighbor %s timers connect 1\n"
        " address-family ipv4 unicast\n"
        "  network %s\n"
        " exit-address-family\n"
        " address-family ipv4 labeled-unicast\n"
        "  neighbor %s activate\n"
        "  neighbor %s route-map OWN out\n"
        " exit-address-family\n" % (R1, R1, PREFIX, R1, R1),
    )
    put(r1, tree())
    wait_for(established(r2, R1), "r2 never reached r1")

    def refused():
        return None if loops(r1) > 0 else "r1 counted no AS_PATH loop of r2"

    wait_for(refused, "r1 got no route of r2")
    wait_for(taken(r1, False), "r1 took a path with its own AS")


def test_allow_own_as(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for value, present in ((1, True), (None, False), (1, True)):
        before = session(r2, R1)
        put(r1, tree(value))
        wait_for(taken(r1, present), "allow-own-as %s" % value)
        after_change(r2, R1, before, False)


def test_same_tree_from_a_cold_start(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    def observe():
        path = path_from(tgen.gears["r1"], PREFIX, R2)
        if path is None:
            return None
        return path.get("aspath", {}).get("string", "")

    same_tree(tgen, observe, "r2's path at r1", (("r2", R1),))
