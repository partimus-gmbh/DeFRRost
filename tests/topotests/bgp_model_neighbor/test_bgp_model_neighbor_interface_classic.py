#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The derived-address collision in a classic bgpd: r2 (classic) on r2-eth1
(10.0.0.1/31) configures the interface neighbor r2-eth1, which derives r1's
address 10.0.0.0, and the address neighbor 10.0.0.0. r1 (bgpd --model) has one
neighbor, 10.0.0.1. Which of r2's two talks to r1 shows at r2
(interface_lib.holds()): both run over IPv4, so extended next hop does not tell
them apart.

The promise is the model's (test_bgp_model_neighbor_interface_collision):
the address neighbor keeps the address, whatever came first. Before,
`neighbor 10.0.0.0 remote-as 65001` found the interface neighbor by its
derived address and changed its AS instead of making the address neighbor,
`no neighbor 10.0.0.0` would have removed the interface neighbor, and
removing an interface neighbor that came second took the address
neighbor's entry from the connection hash, so that r2 turned away every
later connection from r1.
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
    session,
    stays_up,
    wait_for,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(reason="its subject is a classic bgpd: a classic peer"),
]

R2_IF = "r2-eth1"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start_two_links(request, r2_bgpd="bgpd")
    yield tgen
    tgen.stop_topology()


def r2_bgp(r2, lines):
    "Configure lines in r2's instance."
    classic(r2, "router bgp 65002\n" + lines)


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_interface_first_then_the_address_neighbor_takes_it(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    tree = dict(INSTANCE)
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree["neighbor"] = [{"address": R2_V4, "remote-as": 65002}]
    commit(r1, tree)
    r2_bgp(
        r2,
        " no bgp ebgp-requires-policy\n"
        " neighbor %s interface remote-as external\n"
        " neighbor %s timers connect 1\n" % (R2_IF, R2_IF),
    )
    wait_for(established(r1, R2_V4), "r1's session never came up", count=90)
    wait_for(holds(r2, R2_IF, R1_V4, True), "the interface neighbor never came up")
    before = session(r1, R2_V4)
    r2_bgp(r2, " neighbor %s remote-as 65001\n" % R1_V4)
    r2_bgp(r2, " neighbor %s timers connect 1\n" % R1_V4)
    wait_for(told(r1, R2_V4, before, CONFIG_CHANGE), "r1 was not told once")
    wait_for(back_up(r1, R2_V4, before), "r1's session is not back", count=90)
    wait_for(holds(r2, R2_IF, R1_V4, False), "r1 does not talk to the address neighbor")
    wait_for(waits_held(r2, R2_IF), "the interface neighbor does not wait")


def test_the_address_neighbor_goes_the_interface_neighbor_comes(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r1, R2_V4)
    r2_bgp(r2, " no neighbor %s\n" % R1_V4)
    wait_for(told(r1, R2_V4, before, DECONFIGURED), "r1 was not told the removal")
    wait_for(back_up(r1, R2_V4, before), "r1's session is not back", count=90)
    wait_for(
        holds(r2, R2_IF, R1_V4, True), "r1 does not talk to the interface neighbor"
    )


def test_address_first_the_interface_neighbor_waits(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r2_bgp(r2, " no neighbor %s interface\n" % R2_IF)
    lines = " neighbor %s remote-as 65001\n neighbor %s passive\n" % (R1_V4, R1_V4)
    r2_bgp(r2, lines)
    wait_for(established(r1, R2_V4), "r1's session never came up", count=90)
    wait_for(holds(r2, R2_IF, R1_V4, False), "the address neighbor never came up")
    before = session(r1, R2_V4)
    r2_bgp(r2, " neighbor %s interface remote-as external\n" % R2_IF)
    wait_for(stays_up(r1, R2_V4, before), "the interface neighbor took the session")
    wait_for(waits_held(r2, R2_IF, reason=False), "the interface neighbor has it")


def test_the_interface_neighbor_goes_the_address_neighbor_stays(tgen):
    """After the removal r2 closes its session: r1's new connection must
    find r2's address neighbor, which only accepts."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r1, R2_V4)
    r2_bgp(r2, " no neighbor %s interface\n" % R2_IF)
    wait_for(stays_up(r1, R2_V4, before), "the removal touched r1's session")
    assert neighbor(r2, R2_IF) == {}, "r2 still runs %s" % R2_IF
    r2.vtysh_cmd("clear bgp %s" % R1_V4)
    wait_for(back_up(r1, R2_V4, before), "r2 turned r1's new connection away", count=90)
    wait_for(holds(r2, R2_IF, R1_V4, False), "r1 does not talk to the address neighbor")
