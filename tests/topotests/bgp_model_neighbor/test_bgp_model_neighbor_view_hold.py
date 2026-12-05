#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The one decision per neighbor and commit (bgpd/bgp_session_hold.h) for the
neighbor of a view, seen at the other end: r1 (bgpd --model)
runs the base instance and the view v1 with the neighbor r2 (classic).

The removals of every instance run after the rows of every instance and
before any instance makes a neighbor (bgp_model_instances_neighbors_apply(),
bgpd/bgp_model.c). A removal is told at once (bgp_session_unconfig()), so
it must come after the shutdown of its instance in the same commit:

- The view shut down silently and r2 removed in one commit: r2 receives no
  NOTIFICATION. With the removals before the rows, the removal sent the
  Cease "peer de-configured".
- The view shut down with a NOTIFICATION and r2 removed in one commit: r2
  receives one, administrative shutdown, as the shutdown decided.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import vtysh_lines, vtysh_ok
from interface_lib import told
from neighbor_lib import (
    BGP,
    INSTANCE,
    MODULE,
    R1,
    R2,
    backend,
    commit,
    established,
    loads_ok,
    not_established,
    notifications,
    remove,
    session,
    start,
    wait_for,
)
from view_lib import (
    ADMIN_SHUTDOWN,
    NET2,
    VIEW_AS,
    classic_external,
    talks_to,
    view,
    view_path,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

R2_IN_VIEW = view_path() + "/neighbor[address='%s']" % R2


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, ("r1", "r2"))
    yield tgen
    tgen.stop_topology()


def view_with_r2(r1, r2):
    """The view v1 up (its admin-state and shutdown-sends-notification
    unset) with r2 as its neighbor, r2's session Established."""
    remove(r1, view_path() + "/admin-state")
    remove(r1, view_path() + "/shutdown-sends-notification")
    commit(r1, {"view": [view(neighbor=[{"address": R2, "remote-as": 65002}])]})
    wait_for(talks_to(r2, R1, VIEW_AS), "r2 does not talk to the view", count=90)


def shut_down_and_remove(r1, notify):
    "One commit: the view v1 disabled (notify: with a NOTIFICATION), r2 removed from it."
    tree = dict(INSTANCE)
    tree["view"] = [
        view(**{"admin-state": "disable", "shutdown-sends-notification": notify})
    ]
    commit_with_removal(r1, tree)


def commit_with_removal(r1, tree):
    """Merge tree below /frr-bgp:bgp and remove r2 from the view in one
    commit of the MD-CLI (as one_commit() of test_bgp_model_neighbor_hold):
    it must succeed."""
    lines = ["/!md-cli", "edit-config exclusive"]
    lines.append(
        "edit merge %s %s" % (BGP, json.dumps({MODULE: tree}, separators=(",", ":")))
    )
    lines.append("edit remove %s%s" % (BGP, R2_IN_VIEW))
    lines += ["commit", "quit-config"]
    status, out = vtysh_lines(r1, lines)
    vtysh_ok(r1, "one commit of a merge and a removal", status, out)
    assert "error" not in out.lower(), out


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_a_silent_view_shutdown_governs_a_removed_neighbor(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    classic_external(r2, 65002, NET2)
    commit(r1, dict(INSTANCE))
    view_with_r2(r1, r2)
    count = notifications(r2, R1)
    shut_down_and_remove(r1, False)
    wait_for(not_established(r2, R1), "r2's session is still up")
    assert notifications(r2, R1) == count, session(r2, R1)


def test_a_loud_view_shutdown_governs_a_removed_neighbor(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    view_with_r2(r1, r2)
    wait_for(established(r2, R1), "r2 did not come back")
    before = session(r2, R1)
    shut_down_and_remove(r1, True)
    wait_for(told(r2, R1, before, ADMIN_SHUTDOWN), "r2 was not told the shutdown once")
    wait_for(not_established(r2, R1), "r2's session is still up")
