#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The next hop of a neighbor in IPv4 unicast, one owner: route-server-client,
next-hop-self and send-unchanged/next-hop, where the written next-hop leaf
beats the value derived from route-server-client.

r3 (AS 65003, on s2) sends r1 203.0.113.0/24 with its next hop
198.51.100.3; r1 sends it on to r2 (AS 65002, on s1), a member of the
peer-group G. r2 gets r3's next hop while r1 keeps it, else r1's own
192.0.2.1 (r3's next hop is not on r2's subnet). r2 takes the path
without r1's AS that a route server sends (no enforce-first-as toward r1).

Each step is one commit; r2's next hop and its session are observed:
- no route-server-client: 192.0.2.1;
- route-server-client at G, next-hop unset: 198.51.100.3, one reset
  (route-server-client resets, peer_change_reset);
- send-unchanged/next-hop false at r2: 192.0.2.1, no reset;
- that leaf removed: 198.51.100.3 again;
- next-hop-self at G: 192.0.2.1 (the derived value gives way to
  next-hop-self), then removed: 198.51.100.3;
- send-unchanged/next-hop true at r2, then route-server-client removed at
  G (one reset): 198.51.100.3 stays, the written true;
- that leaf removed: 192.0.2.1.
The state of route-server-client at G is then reached from a cold start
(same_tree()).
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from neighbor_af_lib import (
    R1,
    R1_S2,
    R2,
    R3,
    after_change,
    backend,
    classic_peer,
    entry_of,
    established,
    loads_ok,
    next_hop_is,
    path_from,
    put,
    same_tree,
    session,
    set_leaf,
    start,
    tree_of,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PREFIX = "203.0.113.0/24"
FAMILY = "address-family/ipv4-unicast/"
RS = FAMILY + "route-server-client"
SELF = FAMILY + "next-hop-self/enabled"
UNCHANGED = FAMILY + "send-unchanged/next-hop"

# (layer, leaf, value written or None for removed, next hop at r2, reset)
STEPS = [
    ("group", RS, True, R3, True),
    ("neighbor", UNCHANGED, False, R1, False),
    ("neighbor", UNCHANGED, None, R3, False),
    ("group", SELF, True, R1, False),
    ("group", SELF, None, R3, False),
    ("neighbor", UNCHANGED, True, R3, False),
    ("group", RS, None, R3, True),
    ("neighbor", UNCHANGED, None, R1, False),
]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, ("r1", "r2", "r3"))
    yield tgen
    tgen.stop_topology()


def tree():
    return tree_of(
        [{"address": R2, "peer-group": "G"}, {"address": R3, "remote-as": 65003}],
        [{"name": "G", "remote-as": 65002}],
    )


def test_the_routes_come(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    wait_for(backend(r1), "bgpd is no backend of mgmtd")
    classic_peer(
        r2,
        65002,
        R1,
        " neighbor %s passive\n no neighbor %s enforce-first-as\n" % (R1, R1),
    )
    classic_peer(
        r3,
        65003,
        R1_S2,
        " address-family ipv4 unicast\n  network %s\n exit-address-family\n" % PREFIX,
    )
    put(r1, tree())
    wait_for(established(r2, R1), "r2 never reached r1")
    wait_for(established(r3, R1_S2), "r3 never reached r1")
    wait_for(next_hop_is(r2, PREFIX, R1, R1), "r1 does not send its own next hop")


def test_next_hop_steps(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    data = tree()
    for layer, leaf, value, hop, reset in STEPS:
        before = session(r2, R1)
        set_leaf(entry_of(data, layer), leaf, value)
        put(r1, data)
        after_change(r2, R1, before, reset)
        wait_for(
            next_hop_is(r2, PREFIX, R1, hop),
            "%s %s at %s" % (leaf, value, layer),
        )


def test_same_tree_from_a_cold_start(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    data = tree()
    set_leaf(entry_of(data, "group"), RS, True)
    put(r1, data)
    wait_for(next_hop_is(r2, PREFIX, R1, R3), "the route server keeps the next hop")

    def observe():
        path = path_from(r2, PREFIX, R1)
        if path is None:
            return None
        return (
            path.get("nexthops", [{}])[0].get("ip"),
            path.get("aspath", {}).get("string", ""),
        )

    same_tree(tgen, observe, "r3's route at r2", (("r2", R1), ("r3", R1_S2)))
