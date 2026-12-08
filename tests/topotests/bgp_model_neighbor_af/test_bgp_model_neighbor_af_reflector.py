#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
route-reflector-client (RFC 4456) of a neighbor in IPv4 unicast, through
every state at the peer-group G and its member r2.

r1, r2 and r3 are in AS 65001 (internal sessions). r3 sends r1
203.0.113.0/24; r1 reflects it to r2 exactly while r2 resolves to a
client. Each change of what r2 resolves to resets its session once (one
NOTIFICATION at r2, peer_change_reset); a write that leaves it resolved as
it was touches nothing. At the end the tree is reached again from a cold
start (same_tree()).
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
    path_from,
    put,
    same_tree,
    session,
    set_leaf,
    start,
    steps,
    tree_of,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PREFIX = "203.0.113.0/24"
PATH = "address-family/ipv4-unicast/route-reflector-client"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, ("r1", "r2", "r3"))
    yield tgen
    tgen.stop_topology()


def reflected(r2, present):
    "A check: r2 has PREFIX from r1 (present) or not."

    def check():
        has = path_from(r2, PREFIX, R1) is not None
        if has == present:
            return None
        return "r2 %s %s from r1" % ("lacks" if present else "still has", PREFIX)

    return check


def tree():
    return tree_of(
        [{"address": R2, "peer-group": "G"}, {"address": R3, "remote-as": 65001}],
        [{"name": "G", "remote-as": "internal"}],
    )


def test_the_routes_come(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    wait_for(backend(r1), "bgpd is no backend of mgmtd")
    classic_peer(r2, 65001, R1, " neighbor %s passive\n" % R1)
    classic_peer(
        r3,
        65001,
        R1_S2,
        " address-family ipv4 unicast\n  network %s\n exit-address-family\n" % PREFIX,
    )
    put(r1, tree())
    wait_for(established(r2, R1), "r2 never reached r1")
    wait_for(established(r3, R1_S2), "r3 never reached r1")

    def at_r1():
        return None if path_from(r1, PREFIX, R3) else "r1 has no %s from r3" % PREFIX

    wait_for(at_r1, "r3's route")
    wait_for(reflected(r2, False), "r1 reflects without a client")


def test_reflector_client_steps(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    data = tree()
    client = False
    for layer, value, resolved in steps(True, False):
        before = session(r2, R1)
        set_leaf(entry_of(data, layer), PATH, value)
        put(r1, data)
        now = resolved is True
        after_change(r2, R1, before, now != client)
        wait_for(
            reflected(r2, now),
            "route-reflector-client %s at %s" % (value, layer),
        )
        client = now


def test_same_tree_from_a_cold_start(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    data = tree()
    set_leaf(entry_of(data, "group"), PATH, True)
    put(r1, data)
    wait_for(reflected(r2, True), "the group's client")

    def observe():
        path = path_from(r2, PREFIX, R1)
        if path is None:
            return None
        return path.get("aspath", {}).get("string", "")

    same_tree(tgen, observe, "r3's route at r2", (("r2", R1), ("r3", R1_S2)))
