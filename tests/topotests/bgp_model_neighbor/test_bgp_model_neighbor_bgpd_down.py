#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The same tree with bgpd running, stopped and started again.

- A refused commit leaves running, candidate and the session: r2's
  session stays the same one.
- With bgpd stopped, the same commit is refused (mgmtd runs the same
  rules), and a valid commit is taken: the hold time of neighbor-defaults.
- bgpd started again takes mgmtd's running in full: r2 agrees the hold
  time of that commit.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import config_loads_ok, edit_refused
from neighbor_lib import (
    BGP,
    INSTANCE,
    MODULE,
    R1,
    R2,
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

# bgp_shutdown_message_refused(), bgpd/bgp_model_rules.c
MESSAGE = "neighbor %s: %% Shutdown message size exceeded 255" % R2
TOO_LONG = {"neighbor": [{"address": R2, "shutdown-message": "é" * 128}]}


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, ("r1", "r2"))
    yield tgen
    tgen.stop_topology()


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_the_session_comes_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    classic_peer(r2, 65002)
    tree = dict(INSTANCE)
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree["neighbor"] = [{"address": R2, "remote-as": 65002}]
    commit(r1, tree)
    wait_for(established(r2, R1), "r2 never reached r1")


def test_a_refused_commit_leaves_the_session(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)

    def same_session():
        wait_for(stays_up(r2, R1, before), "the refused commit touched r2's session")

    edit_refused(r1, "merge", BGP, {MODULE: TOO_LONG}, MESSAGE, BGP, same_session)


def test_with_bgpd_stopped(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.net.killRouterDaemons(["bgpd"])
    wait_for(backend(r1, present=False), "bgpd did not stop")
    edit_refused(r1, "merge", BGP, {MODULE: TOO_LONG}, MESSAGE, BGP)
    commit(r1, {"neighbor-defaults": {"timers": {"holdtime": 60}}})


def test_bgpd_starts_with_the_commit_it_missed(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r1.net.startRouterDaemons(["bgpd"])
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd did not come back")

    def agreed():
        got = neighbor(r2, R1)
        if got.get("bgpState") != "Established":
            return "r2's session is %s" % got.get("bgpState")
        if got.get("bgpTimerHoldTimeMsecs") != 60000:
            return "r2 agreed %s ms" % got.get("bgpTimerHoldTimeMsecs")
        return None

    wait_for(agreed, "r2 did not agree the hold time of the missed commit")
