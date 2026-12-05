#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
An accepted connection gets the socket settings of the instance that owns
its neighbor, as an outgoing one does. r1 (bgpd --model) runs the base
instance (AS 65001) and the view v1 (AS 65010) with the passive neighbor
r2; r2 (classic) connects. The base instance and the view share r1's
listening socket. Whether the kernel runs TCP keepalive on r1's socket of
the session shows in its timer (ss -o).

- tcp-keepalive in the view only: r1's socket of r2's session runs the
  keepalive timer.
- tcp-keepalive in the base instance only, a new connection: r1's socket
  runs no keepalive timer.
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
    commit,
    loads_ok,
    remove,
    session,
    start,
    wait_for,
)
from view_lib import (
    NET2,
    VIEW_AS,
    classic_external,
    keepalive_runs,
    talks_to,
    view,
    view_path,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

KEEPALIVE = {"idle": 20, "interval": 5, "probes": 3}
R2_PASSIVE = {
    "address": R2,
    "remote-as": 65002,
    "transport": {"passive-mode": True},
}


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


def test_the_view_s_keepalive_on_an_accepted_connection(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    classic_external(r2, 65002, NET2)
    data = dict(INSTANCE)
    data["view"] = [view(neighbor=[R2_PASSIVE], **{"tcp-keepalive": KEEPALIVE})]
    commit(r1, data)
    wait_for(talks_to(r2, R1, VIEW_AS), "r1's view did not take r2", count=90)
    wait_for(
        keepalive_runs(r1, R2, True),
        "r1's socket of the view's session has no keepalive",
    )


def test_the_base_s_keepalive_stays_off_the_view_s_session(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(r1, {"tcp-keepalive": KEEPALIVE})
    remove(r1, view_path() + "/tcp-keepalive")
    before = session(r2, R1)
    r2.vtysh_cmd("clear bgp %s" % R1)
    wait_for(back_up(r2, R1, before), "r2's session is not back", count=90)
    wait_for(talks_to(r2, R1, VIEW_AS), "r1's view did not take r2 again")
    wait_for(
        keepalive_runs(r1, R2, False), "r1's socket of the view's session has keepalive"
    )
