#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The hold of r1's neighbours at the start and when no loader runs
(hold_lib.py):

- the load of frr.conf at the start (vtysh -f): mgmtd sends bgpd its first
  configuration, neighbours included, while bgpd's loader waits for it, so
  they are held until the end of the load and released together;
- bgpd started alone, without a loader, and a neighbour configured at run
  time: nothing is held;
- mgmtd ends, bgpd in model mode ends with it, both start again with the
  load of frr.conf: the new bgpd holds its neighbours until its end.

The tests run in order and each starts from the state the one before left.
"""

import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import config_loads_ok, edit_ok

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from hold_lib import (
    BGP,
    BGP_MODULE,
    PEERS,
    debug_on,
    log_offset,
    not_held,
    released_together,
    restore,
    sessions,
    start,
    wait_daemons,
    wait_established,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

R3 = "10.0.2.3"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def test_held_until_the_end_of_the_boot_load(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    config_loads_ok(r1)
    released_together(r1, 0)


def test_bgpd_alone_holds_nothing(tgen):
    "bgpd started alone takes its first configuration from mgmtd at once."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    try:
        r1.net.killRouterDaemons(["bgpd"])
        error = r1.net.startRouterDaemons(["bgpd"], replay_config=False)
        assert error == "", "starting bgpd: %s" % error
        assert wait_established(r1) is None
    finally:
        restore(r1)


def test_neighbour_at_run_time_is_not_held(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    debug_on(r1)
    edit_ok(r1, "delete", BGP + "/neighbor[address='%s']" % R3)

    def gone():
        return None if sessions(r1)[R3] is None else "r3 is still a neighbour"

    _, why = topotest.run_and_expect(gone, None, count=20, wait=0.5)
    assert why is None, why
    offset = log_offset(r1)
    neighbour = {"address": R3, "remote-as": 65003}
    edit_ok(r1, "merge", BGP, {BGP_MODULE: {"neighbor": [neighbour]}})
    assert wait_established(r1, (R3,)) is None
    not_held(r1, offset, (R3,))


def test_held_by_a_new_bgpd_after_mgmtd_ended(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    try:
        r1.net.killRouterDaemons(["mgmtd"])
        assert wait_daemons(r1, ["zebra"], ["mgmtd", "bgpd"]) is None
        offset = log_offset(r1)
        error = r1.net.startRouterDaemons(["mgmtd", "bgpd"])
        assert error == "", "starting mgmtd and bgpd: %s" % error
        config_loads_ok(r1)
        released_together(r1, offset, tuple(PEERS))
    finally:
        restore(r1)
