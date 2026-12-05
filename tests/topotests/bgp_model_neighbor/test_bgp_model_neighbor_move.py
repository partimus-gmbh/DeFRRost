#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A move between two peer-groups of equal values where the neighbor takes
its AS from the group.

r2 (AS 65002) and r3 (AS 65003) are neighbors of r1 that write no
remote-as of their own: each takes `external` from its peer-group. G and
H set the same values. While both are in G they share an update group of
r1. Moving r2 to H resolves remote-as from H now, to the same mode: r1
calls nothing for its identity and the session stays (r2's uptime grows,
no NOTIFICATION), the update groups split and r1 shows r2 in H. Moving it
back joins them again, the session still the same.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from neighbor_lib import (
    INSTANCE,
    R1,
    R2,
    R3,
    backend,
    classic_peer,
    commit,
    established,
    loads_ok,
    neighbor,
    session,
    start,
    stays_up,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def update_groups(r1):
    """The peers of each IPv4 unicast update group of r1, as sets of
    addresses (show bgp ipv4 unicast update-groups json)."""
    reply = json.loads(r1.vtysh_cmd("show bgp ipv4 unicast update-groups json"))
    groups = []
    for group in reply.get("default", {}).values():
        peers = set()
        for subgroup in group.get("subGroup", []):
            peers.update(subgroup.get("peers", []))
        groups.append(peers)
    return groups


def grouped(r1, together):
    "A check: r2 and r3 are in one update group of r1 (together) or in two."

    def check():
        groups = update_groups(r1)
        same = any(R2 in peers and R3 in peers for peers in groups)
        both = all(any(addr in peers for peers in groups) for addr in (R2, R3))
        if both and same == together:
            return None
        return "r1's update groups: %s" % groups

    return check


def in_group(r1, name):
    "A check: r1 shows r2 in the peer-group name."

    def check():
        got = neighbor(r1, R2).get("peerGroup")
        return None if got == name else "r1 shows r2 in %s" % got

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_both_take_their_as_from_g(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    classic_peer(r2, 65002)
    classic_peer(r3, 65003)
    equal = {"remote-as": "external", "timers": {"connect-retry": 1}}
    tree = dict(INSTANCE)
    tree["peer-group"] = [dict(equal, name="G"), dict(equal, name="H")]
    tree["neighbor"] = [
        {"address": R2, "peer-group": "G"},
        {"address": R3, "peer-group": "G"},
    ]
    commit(r1, tree)
    wait_for(established(r2, R1), "r2 never reached r1")
    wait_for(established(r3, R1), "r3 never reached r1")
    wait_for(grouped(r1, True), "r2 and r3 are not in one update group in G")


def test_the_move_to_h_keeps_the_session(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)
    commit(r1, {"neighbor": [{"address": R2, "peer-group": "H"}]})
    wait_for(stays_up(r2, R1, before), "the move touched r2's session")
    wait_for(grouped(r1, False), "the update groups did not see the move")
    wait_for(in_group(r1, "H"), "r1 does not show the move")


def test_the_move_back_keeps_the_session(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)
    commit(r1, {"neighbor": [{"address": R2, "peer-group": "G"}]})
    wait_for(stays_up(r2, R1, before), "the move back touched r2's session")
    wait_for(grouped(r1, True), "the update groups did not see the move back")
    wait_for(in_group(r1, "G"), "r1 does not show the move back")
