#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
bgpd of a leaf with a single-active segment starts: no VLAN opens before the
first routes of its neighbors are in. The scripted peer owes its End-of-RIB
until a test sends it. The steps are in mode_cases.py.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
import mode_cases as cases
from mode_drivers import Configured
from mode_lab import end_of_rib, lab, sessions, within

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab(request, manual_eor=True)


@pytest.fixture(name="driver")
def fixture_driver(tgen):
    for name in ("leaf1", "leaf2"):
        within(60, sessions(tgen, name), "all sessions")
    end_of_rib(tgen, "leaf1")
    yield Configured(tgen)
    cases.clean_up(tgen)


@pytest.mark.parametrize("owed", ("End-of-RIB", "neighbor", "session"))
def test_start_waits_for_first_routes(tgen, driver, owed):
    cases.start_waits_for_first_routes(tgen, driver, owed)


@pytest.mark.parametrize("daemons", (["bgpd"], ["zebra", "bgpd"]), ids="+".join)
def test_graceful_restart_waits_for_the_table(tgen, driver, daemons):
    cases.graceful_restart_waits_for_the_table(tgen, driver, daemons)


@pytest.mark.parametrize("at_once", (True, False), ids=("at-once", "in-time"))
def test_forwarder_is_forgotten(tgen, driver, at_once):
    cases.forwarder_is_forgotten(tgen, driver, at_once)


@pytest.mark.parametrize("late", (0, 20))
def test_graceful_restart_of_the_forwarder(tgen, driver, late):
    cases.graceful_restart_of_the_forwarder(tgen, driver, late)
