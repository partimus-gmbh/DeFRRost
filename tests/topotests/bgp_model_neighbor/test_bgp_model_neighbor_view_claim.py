#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The address rule across the instances of the default VRF: an
address neighbor keeps its address against a neighbor on an interface
that derived it, also when the two are in two instances. r1 (bgpd
--model) on r1-eth1 (10.0.0.0/31) has the interface neighbor r1-eth1 in
its base instance (AS 65001), which derives r2's address 10.0.0.1; the
view v1 (AS 65010) then gets the address neighbor 10.0.0.1. r2 (classic)
has one neighbor, 10.0.0.0, by remote-as external: the AS it sees tells
which of r1's instances talks to it.

- The view's address neighbor made: r2 is told once (Cease "other
  configuration change") and talks to the view; the base's interface
  neighbor waits with the reason.
- The view's address neighbor removed: r2 is told "peer de-configured"
  and talks to the base's interface neighbor again.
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
    start_two_links,
    told,
    waits_held,
)
from neighbor_lib import (
    INSTANCE,
    backend,
    classic,
    commit,
    loads_ok,
    remove,
    session,
    wait_for,
)
from view_lib import BASE_AS, VIEW_AS, talks_to, view, view_path

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

R1_IF = "r1-eth1"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start_two_links(request)
    yield tgen
    tgen.stop_topology()


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_the_interface_neighbor_of_the_base_instance(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    classic(
        r2,
        "router bgp 65002\n"
        " no bgp ebgp-requires-policy\n"
        " neighbor %s remote-as external\n"
        " neighbor %s timers connect 1\n" % (R1_V4, R1_V4),
    )
    tree = dict(INSTANCE)
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree["interface-neighbor"] = [{"interface": R1_IF, "remote-as": 65002}]
    commit(r1, tree)
    wait_for(talks_to(r2, R1_V4, BASE_AS), "r2 does not talk to the base", count=90)


def test_the_view_takes_the_address(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1_V4)
    commit(r1, {"view": [view(neighbor=[{"address": R2_V4, "remote-as": 65002}])]})
    wait_for(told(r2, R1_V4, before, CONFIG_CHANGE), "r2 was not told once")
    wait_for(back_up(r2, R1_V4, before), "r2's session is not back", count=90)
    wait_for(talks_to(r2, R1_V4, VIEW_AS), "r2 does not talk to the view")
    wait_for(waits_held(r1, R1_IF), "the base's interface neighbor does not wait")


def test_the_view_gives_the_address_back(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1_V4)
    remove(r1, view_path() + "/neighbor[address='%s']" % R2_V4)
    wait_for(told(r2, R1_V4, before, DECONFIGURED), "r2 was not told the removal")
    wait_for(back_up(r2, R1_V4, before), "r2's session is not back", count=90)
    wait_for(talks_to(r2, R1_V4, BASE_AS), "r2 does not talk to the base again")
