#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The end of a view gives its addresses back, in a classic bgpd
(test_bgp_model_neighbor_view_claim_ends for the model). r2 (classic) on
r2-eth1 (10.0.0.1/31) has the interface neighbor r2-eth1 in its base
instance (AS 65002), which derives r1's address 10.0.0.0, and the view v1
(AS 65020) with the address neighbor 10.0.0.0, which holds the address:
the base's interface neighbor waits without one. r1 (bgpd --model) has
one neighbor, 10.0.0.1, by remote-as external: the AS it sees tells which
of r2's instances talks to it.

- `no router bgp 65020 view v1`: r1 talks to r2's base instance again.
  The end of the view calls peer_address_free() for its neighbors; if
  it skipped them, the waiting interface neighbor would never start.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from interface_lib import R1_V4, R2_V4, back_up, start_two_links, waits_held
from neighbor_lib import (
    INSTANCE,
    backend,
    classic,
    commit,
    loads_ok,
    session,
    wait_for,
)
from view_lib import talks_to

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(reason="its subject is a classic bgpd: a classic peer"),
]

R2_IF = "r2-eth1"
R2_BASE_AS = 65002
R2_VIEW_AS = 65020


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start_two_links(request, r2_bgpd="bgpd")
    yield tgen
    tgen.stop_topology()


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_the_view_holds_the_address_of_the_base(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    tree = dict(INSTANCE)
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree["neighbor"] = [{"address": R2_V4, "remote-as": "external"}]
    commit(r1, tree)
    classic(
        r2,
        "router bgp %s\n"
        " no bgp ebgp-requires-policy\n"
        " neighbor %s interface remote-as external\n"
        " neighbor %s timers connect 1\n" % (R2_BASE_AS, R2_IF, R2_IF),
    )
    wait_for(talks_to(r1, R2_V4, R2_BASE_AS), "r1 does not talk to the base", count=90)
    before = session(r1, R2_V4)
    classic(
        r2,
        "router bgp %s view v1\n"
        " no bgp ebgp-requires-policy\n"
        " neighbor %s remote-as external\n"
        " neighbor %s timers connect 1\n" % (R2_VIEW_AS, R1_V4, R1_V4),
    )
    wait_for(back_up(r1, R2_V4, before), "r1's session is not back", count=90)
    wait_for(talks_to(r1, R2_V4, R2_VIEW_AS), "r1 does not talk to the view")
    wait_for(waits_held(r2, R2_IF), "the base's interface neighbor does not wait")


def test_the_end_of_the_view_gives_the_address_back(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r1, R2_V4)
    classic(r2, "no router bgp %s view v1\n" % R2_VIEW_AS)
    wait_for(back_up(r1, R2_V4, before), "r1's session is not back", count=90)
    wait_for(talks_to(r1, R2_V4, R2_BASE_AS), "r1 does not talk to the base again")
