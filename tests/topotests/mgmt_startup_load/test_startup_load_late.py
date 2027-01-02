#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Every daemon starts before the load of frr.conf, which comes late: mgmtd
holds the first configuration of zebra and staticd until `vtysh -b`, as
the service script runs it after it started all daemons, has loaded the
file. zebra then applies the profile once and deletes nothing.

Then mgmtd restarts alone under zebra and staticd, and `vtysh -b -d
mgmtd`, as the service script and watchfrr run it for mgmtd alone, loads
the file again: they apply nothing under the roots they replace on a new
connection, the profile, the lists and the route-maps. They validate each
commit of the load as the whole configuration it would give them, what
they prepare of it is aborted.

Last, mgmtd restarts again and frr.conf is gone when `vtysh -b` opens it:
the load ends at mgmtd as one that cannot be read, the startup gate is
complete at once, not at the bound, and vtysh exits 1.
"""

import os
import sys

import pytest
from lib.topogen import Topogen
from lib.topotest import run_and_expect

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from startup_lib import (
    FRR_CONF,
    LOADED,
    WAITING,
    applied_once,
    debug_off,
    debug_on,
    held_ok,
    no_root_callbacks,
    restart_mgmtd,
    sid_ok,
    run_ok,
    startup_config,
    wait_first_config,
)

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "staticd"])
    # the test loads frr.conf itself, late
    r1.net.skip_unified_vtysh = True
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def test_held_until_the_boot_load(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    held_ok(r1)
    state = startup_config(r1)
    assert state and state.startswith(WAITING), state
    offsets = debug_on(r1)
    try:
        run_ok(r1, "vtysh -b")
        wait_first_config(r1)
        assert startup_config(r1) == LOADED
        applied_once(r1, offsets)
        sid_ok(r1)
    finally:
        debug_off(r1)


def test_mgmtd_alone_and_its_boot_load(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    offsets = debug_on(r1)
    try:
        restart_mgmtd(r1)
        held_ok(r1)
        run_ok(r1, "vtysh -b -d mgmtd")
        wait_first_config(r1)
        assert startup_config(r1) == LOADED
        no_root_callbacks(r1, offsets, "apply")
        sid_ok(r1)
    finally:
        debug_off(r1)


def test_boot_load_of_a_file_that_does_not_open(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    restart_mgmtd(r1)
    held_ok(r1)
    # mgmtd saw the file at its start: it waits for a load of it
    assert startup_config(r1).startswith(WAITING), startup_config(r1)
    r1.cmd_raises("mv %s %s.away" % (FRR_CONF, FRR_CONF))
    try:
        status, out, err = r1.net.cmd_status("timeout 30 vtysh -b", warn=False)
    finally:
        r1.cmd_raises("mv %s.away %s" % (FRR_CONF, FRR_CONF))
    assert status == 1, "vtysh -b exited %s\n%s%s" % (status, out, err)
    # at once, not at the bound: running is not whole after the restart,
    # the backends keep what they hold, the gate is complete
    ok, _ = run_and_expect(lambda: startup_config(r1), LOADED, count=20, wait=0.5)
    assert ok, startup_config(r1)
