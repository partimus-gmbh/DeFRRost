#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
frr.conf exists, but nothing loads it: mgmtd holds the first
configuration of zebra and staticd, and gives it to them at the bound,
60 s after its start, with a warning in its log.
"""

import os
import sys
import time

import pytest
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from startup_lib import (
    BOUND,
    TIMED_OUT,
    WAITING,
    held_ok,
    startup_config,
    wait_first_config,
)

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

STARTED = []


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "staticd"])
    r1.net.skip_unified_vtysh = True
    STARTED.append(time.monotonic())
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def test_held_without_a_load(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    held_ok(r1)
    state = startup_config(r1)
    assert state and state.startswith(WAITING), state


def test_released_at_the_bound(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    wait_first_config(r1, timeout=BOUND + 30)
    took = time.monotonic() - STARTED[0]
    assert took >= BOUND, "released %.1f s after the start, before the bound" % took
    assert startup_config(r1) == TIMED_OUT
    with open(os.path.join(r1.gearlogdir, "mgmtd.log"), "rb") as log:
        text = log.read().decode("utf-8", "replace")
    assert "no configuration load ended within %d s" % BOUND in text
