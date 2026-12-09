#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
An interface neighbor whose derived address is an address neighbor's of
the same instance in a model
bgpd. r1 (bgpd --model) on r1-eth1 (10.0.0.0/31) has the interface neighbor
r1-eth1, which derives r2's address 10.0.0.1, and the address neighbor
10.0.0.1. r2 (classic) has one neighbor, 10.0.0.0. Which of r1's two
talks to r2 shows at r1 (interface_lib.holds()): both run over IPv4, so
extended next hop does not tell them apart.

The promise: the address neighbor keeps the address, whatever came first.
The interface neighbor then has no address and no session, and shows why
where it gave up a session; when the address neighbor goes it takes the
address and its session comes up. Removing the interface neighbor leaves
the address neighbor as it is, a new connection from r2 included (the
removal leaves the address neighbor's entry in the connection hash, so r1
takes every later connection from r2).

- interface neighbor first, then the address neighbor: r2 is told once
  (Cease "other configuration change") and talks to the address neighbor;
  the address neighbor removed: r2 is told "peer de-configured" and talks
  to the interface neighbor again;
- address neighbor first (passive, so that r2 opens every connection),
  then the interface neighbor: r2's session stays; the interface neighbor
  removed: it still stays, and after r2 closes it, r2's new connection is
  taken;
- both in one commit: the address neighbor.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from interface_lib import (
    CONFIG_CHANGE,
    DECONFIGURED,
    R1_V4,
    R2_V4,
    back_up,
    holds,
    start_two_links,
    told,
    waits_held,
)
from neighbor_lib import (
    INSTANCE,
    backend,
    classic,
    commit,
    established,
    loads_ok,
    neighbor,
    remove,
    session,
    stays_up,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

R1_IF = "r1-eth1"
IFACE = "/interface-neighbor[interface='%s']" % R1_IF
ADDRESS = "/neighbor[address='%s']" % R2_V4


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start_two_links(request)
    yield tgen
    tgen.stop_topology()


INTERFACE_NEIGHBOR = {"interface": R1_IF, "remote-as": 65002}


def address_neighbor(passive=False):
    "r1's address neighbor 10.0.0.1, passive or not."
    entry = {"address": R2_V4, "remote-as": 65002}
    if passive:
        entry["transport"] = {"passive-mode": True}
    return entry


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_interface_first_then_the_address_neighbor_takes_it(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    classic(
        r2,
        "router bgp 65002\n"
        " no bgp ebgp-requires-policy\n"
        " neighbor %s remote-as 65001\n"
        " neighbor %s timers connect 1\n" % (R1_V4, R1_V4),
    )
    tree = dict(INSTANCE)
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree["interface-neighbor"] = [INTERFACE_NEIGHBOR]
    commit(r1, tree)
    wait_for(established(r2, R1_V4), "r2's session never came up", count=90)
    wait_for(holds(r1, R1_IF, R2_V4, True), "the interface neighbor never came up")
    before = session(r2, R1_V4)
    commit(r1, {"neighbor": [address_neighbor()]})
    wait_for(told(r2, R1_V4, before, CONFIG_CHANGE), "r2 was not told once")
    wait_for(back_up(r2, R1_V4, before), "r2's session is not back", count=90)
    wait_for(holds(r1, R1_IF, R2_V4, False), "r2 does not talk to the address neighbor")
    wait_for(waits_held(r1, R1_IF), "the interface neighbor does not wait")
    wait_for(established(r1, R2_V4), "r1's address neighbor is down")


def test_the_address_neighbor_goes_the_interface_neighbor_comes(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1_V4)
    remove(r1, ADDRESS)
    wait_for(told(r2, R1_V4, before, DECONFIGURED), "r2 was not told the removal")
    wait_for(back_up(r2, R1_V4, before), "r2's session is not back", count=90)
    wait_for(
        holds(r1, R1_IF, R2_V4, True), "r2 does not talk to the interface neighbor"
    )


def test_address_first_the_interface_neighbor_waits(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    remove(r1, IFACE)
    commit(r1, {"neighbor": [address_neighbor(passive=True)]})
    wait_for(established(r2, R1_V4), "r2's session never came up", count=90)
    wait_for(holds(r1, R1_IF, R2_V4, False), "the address neighbor never came up")
    before = session(r2, R1_V4)
    commit(r1, {"interface-neighbor": [INTERFACE_NEIGHBOR]})
    wait_for(stays_up(r2, R1_V4, before), "the interface neighbor took the session")
    wait_for(waits_held(r1, R1_IF, reason=False), "the interface neighbor has it")


def test_the_interface_neighbor_goes_the_address_neighbor_stays(tgen):
    """After the removal r2 closes its session: its new connection must find
    r1's address neighbor, which only accepts."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1_V4)
    remove(r1, IFACE)
    wait_for(stays_up(r2, R1_V4, before), "the removal touched r2's session")
    assert neighbor(r1, R1_IF) == {}, "r1 still runs %s" % R1_IF
    r2.vtysh_cmd("clear bgp %s" % R1_V4)
    wait_for(back_up(r2, R1_V4, before), "r1 turned r2's new connection away", count=90)
    wait_for(holds(r1, R1_IF, R2_V4, False), "r2 does not talk to the address neighbor")


def test_both_in_one_commit_the_address_neighbor(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1_V4)
    remove(r1, ADDRESS)
    wait_for(told(r2, R1_V4, before, DECONFIGURED), "r2 was not told the removal")
    before = session(r2, R1_V4)
    both = {
        "neighbor": [address_neighbor()],
        "interface-neighbor": [INTERFACE_NEIGHBOR],
    }
    commit(r1, both)
    wait_for(back_up(r2, R1_V4, before), "r2's session is not back", count=90)
    wait_for(holds(r1, R1_IF, R2_V4, False), "r2 does not talk to the address neighbor")
    wait_for(waits_held(r1, R1_IF, reason=False), "the interface neighbor has it")
