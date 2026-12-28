#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Two leaves on one Ethernet segment and its mode: with single-active one leaf
passes the frames of a VLAN and the other none, in no direction. The steps are
in mode_cases.py, the picture in mode_lab.py.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
import mode_cases as cases
from mode_drivers import BOTH, Configured
from mode_lab import (
    known_unicast_passes,
    lab,
    openings,
    single_device_setup,
    text,
    within,
    zebra_segment,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

MODES = ("single-active", "all-active")


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab(request, setup=single_device_setup)


@pytest.fixture(name="driver")
def fixture_driver(tgen):
    yield Configured(tgen)
    cases.clean_up(tgen)


def test_unset_is_all_active(tgen, driver):
    """Without a mode both ports let every frame in and known unicast out, the
    forwarder all, and zebra has one forwarder."""
    cases.start(tgen, driver)
    within(20, known_unicast_passes(tgen, *BOTH), "both ports are open")
    got = openings(tgen, ("leaf1",))
    for ways in got["leaf1"].values():
        assert "broadcast" in ways["out"], text(got)
    flags = [zebra_segment(tgen.gears[name]).get("flags", []) for name in BOTH]
    assert ["nonDF" in f for f in flags] == [False, True], flags


def test_standby_is_closed_both_ways(tgen, driver):
    cases.standby_is_closed_both_ways(tgen, driver)


@pytest.mark.parametrize("first", BOTH)
@pytest.mark.parametrize("mode", MODES)
def test_mode_changes_one_by_one(tgen, driver, mode, first):
    cases.mode_changes_one_by_one(tgen, driver, mode, first)


@pytest.mark.parametrize("name", BOTH)
def test_modes_differ(tgen, driver, name):
    cases.modes_differ(tgen, driver, name)


@pytest.mark.parametrize("mode", MODES)
def test_other_mode_at_boot(tgen, driver, mode):
    cases.other_mode_at_boot(tgen, driver, "leaf2", mode)


def test_flap_of_a_standby(tgen, driver):
    cases.flap_of_a_standby(tgen, driver)


def test_flaps_of_the_forwarder(tgen, driver):
    cases.flaps_of_the_forwarder(tgen, driver)


@pytest.mark.parametrize("how", ("port", "node"))
def test_forwarder_leaves(tgen, driver, how):
    cases.forwarder_leaves(tgen, driver, how)


def test_new_vlan(tgen, driver):
    cases.new_vlan(tgen, driver)


def test_entry_moves(tgen, driver):
    cases.entry_moves(tgen, driver)
