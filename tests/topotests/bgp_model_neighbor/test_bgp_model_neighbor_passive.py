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


def test_after_a_restart_of_bgpd_only_r3_connects_again(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    restart_bgpd(r1)
    wait_for(established(r3, R1), "r3 never reached r1 after its restart")
    wait_for(accepted(r1), "r1 has no accepted session to r3 after its restart")
