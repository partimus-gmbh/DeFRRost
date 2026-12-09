#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The first acceptance case of the neighbors in the model: neighbor-defaults
disable every neighbor, the neighbor r3 enables itself and is passive. r3
connects (r1's local port is 179) and the session comes up. An unrelated commit
leaves it: r3's uptime grows and r3 receives no NOTIFICATION. After a restart
of r1's bgpd it comes up again, again only from r3.

That only r3 connects is read at r3: its bgpd logs each connection it
accepts or turns away (debug bgp neighbor-events, bgp_accept() and
bgp_connect_success() in bgpd), and its log has none from r1 in the whole
run. r1's local port 179 alone shows only that the session that won is one
r1 accepted: a connection r1 opened and lost would not show there.

"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from neighbor_lib import (
    INSTANCE,
    R1,
    R3,
    backend,
    classic_peer,
    commit,
    established,
    loads_ok,
    log_since,
    neighbor,
    restart_bgpd,
    session,
    start,
    stays_up,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# BGP_PORT_DEFAULT
BGP_PORT = 179


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, ("r1", "r3"))
    yield tgen
    tgen.stop_topology()


def accepted(r1):
    "A check: r1's session to r3 is Established on a connection r1 accepted."

    def check():
        got = neighbor(r1, R3)
        if got.get("bgpState") != "Established":
            return "r1's session to r3 is %s" % got.get("bgpState")
        if got.get("portLocal") != BGP_PORT:
            return "r1 opened the connection: local port %s" % got.get("portLocal")
        return None

    return check


# What r3's bgpd logs of a connection from r1 that it accepts or turns
# away (bgpd/bgp_network.c, bgp_accept(); bgpd/bgp_fsm.c,
# bgp_connect_success()), each with r1's address in it.
FROM_R1 = [
    "connection from %s" % R1,
    "%s connection rejected" % R1,
    "connection rejected from %s" % R1,
    "incoming conn for %s" % R1,
    "incoming conn from %s" % R1,
    "%s - incoming conn rejected" % R1,
    "%s passive open" % R1,
    "a peering %s that" % R1,
]

# What r3's bgpd logs of a connection it opened to r1 (bgp_connect_success()).
TO_R1 = "%s open active" % R1


def connections_from_r1(r3):
    "The lines of r3's bgpd log of a connection from r1, over the whole run."
    return [line for line in log_since(r3, 0) if any(seen in line for seen in FROM_R1)]


def only_r3_connected(r3):
    """r3 opened a connection to r1 and never saw one from r1. Asserts by
    itself."""
    lines = log_since(r3, 0)
    assert any(TO_R1 in line for line in lines), "r3 logged no connection to r1"
    seen = connections_from_r1(r3)
    assert seen == [], "r1 opened connections to r3: %s" % seen


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_a_passive_neighbor_is_reached_under_disabled_defaults(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    classic_peer(r3, 65003)
    tree = dict(INSTANCE)
    tree["neighbor-defaults"] = {"admin-state": "disable"}
    tree["neighbor"] = [
        {
            "address": R3,
            "remote-as": 65003,
            "admin-state": "enable",
            "transport": {"passive-mode": True},
        }
    ]
    commit(r1, tree)
    wait_for(established(r3, R1), "r3 never reached r1")
    wait_for(accepted(r1), "r1 has no accepted session to r3")
    only_r3_connected(r3)


def test_an_unrelated_commit_leaves_the_session(tgen):
    """Another neighbor and an instance setting: r1 walks r3 again and
    calls nothing for it."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    before = session(r3, R1)
    commit(
        r1,
        {
            "update-group-coalesce-time": 1100,
            "neighbor": [{"address": "192.0.2.9", "remote-as": 65009}],
        },
    )
    wait_for(stays_up(r3, R1, before), "the unrelated commit touched r3's session")
    wait_for(accepted(r1), "r1's session to r3 changed")
    only_r3_connected(r3)


def test_after_a_restart_of_bgpd_only_r3_connects_again(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    restart_bgpd(r1, peers=((r3, R1),))
    wait_for(established(r3, R1), "r3 never reached r1 after its restart")
    wait_for(accepted(r1), "r1 has no accepted session to r3 after its restart")
    only_r3_connected(r3)
