#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
graceful-restart/mode of a model neighbor, seen at r2 (classic,
helper by default) as the mode r1 announces in its OPEN ("remoteGrMode":
Restart, Helper or Disable).

- Every mode to every mode at the neighbor, then at its peer-group: each
  change resets the session once (one NOTIFICATION at r2), but one
  between unset and the mode the instance gives (helper), which keeps the
  session.
- r2's mode under G's other mode, and G's back when r2's goes.
- Unset at both layers: the instance's mode, also after the instance's
  mode changes; a mode of r2's own stays when the instance's changes.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from layers_lib import after_change, write
from neighbor_lib import (
    INSTANCE,
    R1,
    R2,
    backend,
    classic_peer,
    commit,
    established,
    loads_ok,
    neighbor,
    remove,
    session,
    start,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

MODE = "graceful-restart/mode"
# What r2 shows of the mode r1 announces
# (bgp_show_neighbor_graceful_restart_remote_mode(), bgp_vty.c)
SHOWN = {"restarter": "Restart", "helper": "Helper", "disable": "Disable"}
# r2 is passive: r1's connection is the only one, so no collision Cease
# from r1 adds to the NOTIFICATIONs r2 counts (peer_xfer_stats(), bgp_fsm.c).
PASSIVE = " neighbor %s passive\n" % R1

# Each of the twelve moves between unset (None) and the three modes once.
CIRCUIT = [
    None,
    "restarter",
    None,
    "helper",
    None,
    "disable",
    "restarter",
    "helper",
    "restarter",
    "disable",
    "helper",
    "disable",
    None,
]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, ("r1", "r2"))
    yield tgen
    tgen.stop_topology()


def remote_mode(r2, mode):
    "A check: r2's session is Established and r1 announced mode in it."

    def check():
        got = neighbor(r2, R1)
        shown = got.get("gracefulRestartInfo", {}).get("remoteGrMode")
        if got.get("bgpState") == "Established" and shown == SHOWN[mode]:
            return None
        state = got.get("bgpState")
        return "r2: %s, r1's mode %s, not %s" % (state, shown, SHOWN[mode])

    return check


def resets(old, new, instance):
    """Whether r1 resets the session when the resolved mode goes from old
    to new (None: the instance's): bgp_peer_gr_action(), bgp_fsm.c."""
    if old == new:
        return False
    if old is None:
        return new != instance
    if new is None:
        return old != instance
    return True


def move(r1, r2, layer, value, old, new, instance="helper"):
    """Write value at layer (None: remove it), which moves the resolved
    mode from old to new; then r2 sees one reset or none, and the new
    mode."""
    before = session(r2, R1)
    write(r1, layer, MODE, value)
    after_change(r2, R1, before, resets(old, new, instance))
    wait_for(remote_mode(r2, new or instance), "r2 does not see the mode %s" % new)


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_the_session_comes_up_in_the_instances_mode(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    classic_peer(r2, 65002, PASSIVE)
    tree = dict(INSTANCE)
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree["peer-group"] = [{"name": "G", "remote-as": 65002}]
    tree["neighbor"] = [{"address": R2, "peer-group": "G"}]
    commit(r1, tree)
    wait_for(established(r2, R1), "r2 never reached r1")
    wait_for(remote_mode(r2, "helper"), "r1 does not announce the instance's mode")


@pytest.mark.parametrize("layer", ["neighbor", "group"])
def test_every_mode_to_every_mode(tgen, layer):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for old, new in zip(CIRCUIT, CIRCUIT[1:]):
        move(r1, r2, layer, new, old, new)


def test_the_members_mode_under_the_groups_other_mode(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    move(r1, r2, "group", "restarter", None, "restarter")
    move(r1, r2, "neighbor", "disable", "restarter", "disable")
    # r2's mode removed: G's is back
    move(r1, r2, "neighbor", None, "disable", "restarter")
    move(r1, r2, "group", "helper", "restarter", "helper")
    # G's helper removed: the instance's helper, no reset
    move(r1, r2, "group", None, "helper", None)


def test_unset_follows_the_instance(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)
    commit(r1, {"graceful-restart": {"mode": "disable"}})
    after_change(r2, R1, before, True)
    wait_for(remote_mode(r2, "disable"), "r2 does not see the instance's disable")
    # r2's own helper under the instance's disable
    move(r1, r2, "neighbor", "helper", None, "helper", instance="disable")
    # the instance back to helper: r2's own mode, untouched
    before = session(r2, R1)
    remove(r1, "/graceful-restart/mode")
    after_change(r2, R1, before, False)
    wait_for(remote_mode(r2, "helper"), "r2's own helper is gone")
    # r2's helper removed: the instance's helper, no reset
    move(r1, r2, "neighbor", None, "helper", None)
