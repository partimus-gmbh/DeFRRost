#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The AS r1 presents in its OPEN under a confederation, the same after an
edit of remote-as and after a restart of bgpd.

r1 (model, AS 65001) is a member of the confederation 64500. r2 (classic,
AS 65002, outside it) expects r1 as 64500, r3 (classic, AS 65001, in r1's
member AS) expects r1 as 65001. Each refuses an OPEN with another AS, so
an Established session at r2 and r3 shows which AS r1 sent.

- r2 and r3 by their numbers: up.
- One commit turns r2 into `external` and r3 into `internal`: both come
  back.
- A restart of r1's bgpd: both come back.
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
    R2,
    R3,
    backend,
    classic,
    commit,
    established,
    loads_ok,
    neighbor,
    restart_bgpd,
    session,
    start,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

CONFEDERATION = 64500


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def classic_router(router, local_as, r1_as, extra=""):
    """router's classic instance with r1 as neighbor in AS r1_as, which it
    tries every second, plus the lines of extra."""
    classic(
        router,
        "router bgp %s\n"
        " no bgp ebgp-requires-policy\n%s"
        " neighbor %s remote-as %s\n"
        " neighbor %s timers connect 1\n" % (local_as, extra, R1, r1_as, R1),
    )


def came_back(router, before):
    """A check: router's session to r1 is Established again, a later one
    than the session of before (session())."""

    def check():
        got = neighbor(router, R1)
        now = session(router, R1)
        if got.get("bgpState") != "Established":
            return "%s: the session to r1 is %s" % (router.name, got.get("bgpState"))
        if now["connections"] <= before["connections"]:
            return "%s: still the session of before: %s" % (router.name, now)
        return None

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_numbers_under_the_confederation(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    classic_router(r2, 65002, CONFEDERATION)
    classic_router(
        r3, 65001, 65001, extra=" bgp confederation identifier %s\n" % CONFEDERATION
    )
    tree = dict(INSTANCE)
    tree["confederation"] = {"identifier": CONFEDERATION}
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree["neighbor"] = [
        {"address": R2, "remote-as": 65002},
        {"address": R3, "remote-as": 65001},
    ]
    commit(r1, tree)
    wait_for(established(r2, R1), "r2 (outside the confederation) never reached r1")
    wait_for(established(r3, R1), "r3 (in r1's member AS) never reached r1")


def test_external_and_internal_after_the_edit(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    before2, before3 = session(r2, R1), session(r3, R1)
    commit(
        r1,
        {
            "neighbor": [
                {"address": R2, "remote-as": "external"},
                {"address": R3, "remote-as": "internal"},
            ]
        },
    )
    wait_for(came_back(r2, before2), "r2 did not take r1's OPEN after the edit")
    wait_for(came_back(r3, before3), "r3 did not take r1's OPEN after the edit")


def test_external_and_internal_after_a_restart(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    before2, before3 = session(r2, R1), session(r3, R1)
    restart_bgpd(r1, peers=((r2, R1), (r3, R1)))
    wait_for(came_back(r2, before2), "r2 did not take r1's OPEN after the restart")
    wait_for(came_back(r3, before3), "r3 did not take r1's OPEN after the restart")
