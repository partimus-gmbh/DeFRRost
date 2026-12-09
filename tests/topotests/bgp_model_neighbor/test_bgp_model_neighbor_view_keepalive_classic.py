#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
An accepted connection gets the socket settings of the instance that owns
its neighbor, in a classic bgpd (test_bgp_model_neighbor_view_keepalive
for the model). r2 (classic) runs the base instance (AS 65002) and the
view v1 (AS 65020) with the passive neighbor r1; r1 (bgpd --model)
connects. Whether the kernel runs TCP keepalive on r2's socket of the
session shows in its timer (ss -o).

- bgp tcp-keepalive in the view only: r2's socket runs the keepalive
  timer.
- bgp tcp-keepalive in the base instance only, a new connection: r2's
  socket runs no keepalive timer.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from interface_lib import back_up
from neighbor_lib import (
    INSTANCE,
    R1,
    R2,
    backend,
    classic,
    commit,
    loads_ok,
    session,
    start,
    wait_for,
)
from view_lib import keepalive_runs, talks_to

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(reason="its subject is a classic bgpd: a classic peer"),
]

R2_VIEW_AS = 65020


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, ("r1", "r2"), classic=("r2",))
    yield tgen
    tgen.stop_topology()


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_the_view_s_keepalive_on_an_accepted_connection(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    classic(
        r2,
        "router bgp 65002\n"
        " no bgp ebgp-requires-policy\n"
        "exit\n"
        "router bgp %s view v1\n"
        " no bgp ebgp-requires-policy\n"
        " bgp tcp-keepalive 20 5 3\n"
        " neighbor %s remote-as external\n"
        " neighbor %s passive\n" % (R2_VIEW_AS, R1, R1),
    )
    data = dict(INSTANCE)
    data["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    data["neighbor"] = [{"address": R2, "remote-as": "external"}]
    commit(r1, data)
    wait_for(talks_to(r1, R2, R2_VIEW_AS), "r2's view did not take r1", count=90)
    wait_for(
        keepalive_runs(r2, R1, True),
        "r2's socket of the view's session has no keepalive",
    )


def test_the_base_s_keepalive_stays_off_the_view_s_session(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    classic(
        r2,
        "router bgp 65002\n"
        " bgp tcp-keepalive 20 5 3\n"
        "exit\n"
        "router bgp %s view v1\n"
        " no bgp tcp-keepalive\n" % R2_VIEW_AS,
    )
    before = session(r1, R2)
    r1.vtysh_cmd("clear bgp %s" % R2)
    wait_for(back_up(r1, R2, before), "r1's session is not back", count=90)
    wait_for(talks_to(r1, R2, R2_VIEW_AS), "r2's view did not take r1 again")
    wait_for(
        keepalive_runs(r2, R1, False), "r2's socket of the view's session has keepalive"
    )
