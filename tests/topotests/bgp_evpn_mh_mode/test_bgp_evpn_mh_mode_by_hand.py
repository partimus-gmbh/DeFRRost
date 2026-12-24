#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The cases of mode_cases.py against filters written by hand (ByHand of
mode_drivers.py), FRR has no segment. They show that the steps can be passed by
ports that do what a mode asks for, and which wrong port each check sees.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from downstream import ES_PORT, Ruler, run
import mode_cases as cases
from mode_drivers import BOTH, ByHand
from mode_lab import VLANS, closed, is_closed, lab, one_forwarder, openings, text

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab(request, manual_eor=True)


@pytest.fixture(name="driver")
def fixture_driver(tgen):
    yield ByHand(tgen)
    for name in BOTH:
        for port in (ES_PORT, name + "-eth0"):
            tgen.gears[name].run("tc qdisc del dev %s clsact" % port)
    cases.clean_up(tgen)


#
# what the checks see
#


def test_a_half_closed_port_is_seen(tgen, driver):
    "One direction, one VLAN or one kind of frame is enough for a no."
    cases.start(tgen, driver, "single-active")
    leaf2 = tgen.gears["leaf2"]
    vlan = VLANS[1]
    for hook in ("ingress", "egress"):
        run(leaf2, "tc filter del dev %s %s pref %d" % (ES_PORT, hook, 100 + vlan))
        got = openings(tgen)
        assert not is_closed(got["leaf2"][vlan]), text(got)
        assert one_forwarder(tgen)() is not None
        assert closed(tgen, "leaf2")() is not None
        run(
            leaf2,
            "tc filter add dev %s %s pref %d protocol 802.1q flower vlan_id %d"
            " action drop" % (ES_PORT, hook, 100 + vlan, vlan),
        )
    assert one_forwarder(tgen, "leaf1")() is None
    assert one_forwarder(tgen, "leaf2")() is not None


def test_two_open_ports_are_seen(tgen, driver):
    "Both leaves forward for a moment: the ruler counts the frames that return."
    cases.start(tgen, driver, "single-active")
    with Ruler(tgen, VLANS) as ruler:
        ruler.passes("h3 hears h1", frames=100)
        driver.filters["leaf2"] = set()
        for vlan in VLANS:
            for hook in ("ingress", "egress"):
                run(
                    tgen.gears["leaf2"],
                    "tc filter del dev %s %s pref %d" % (ES_PORT, hook, 100 + vlan),
                )
        ruler.passes("both are open", frames=100, to_end=True)
        driver.apply()
    assert ruler.returned > 0, str(ruler)
    cases.check_sound(ruler)


#
# the cases
#


def test_standby_is_closed_both_ways(tgen, driver):
    cases.standby_is_closed_both_ways(tgen, driver)


@pytest.mark.parametrize("first", BOTH)
@pytest.mark.parametrize("mode", ("single-active", "all-active"))
def test_mode_changes_one_by_one(tgen, driver, mode, first):
    cases.mode_changes_one_by_one(tgen, driver, mode, first)


@pytest.mark.parametrize("name", BOTH)
def test_modes_differ(tgen, driver, name):
    cases.modes_differ(tgen, driver, name)


@pytest.mark.parametrize("mode", ("single-active", "all-active"))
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


@pytest.mark.parametrize(
    "mode", (None, "single-active"), ids=("unset", "single-active")
)
def test_admin_state(tgen, driver, mode):
    cases.admin_state(tgen, driver, mode)


def test_disable_then_delete(tgen, driver):
    cases.disable_then_delete(tgen, driver)


def test_with_other_settings(tgen, driver):
    cases.with_other_settings(tgen, driver, lambda each: None)


@pytest.mark.parametrize("owed", ("End-of-RIB", "neighbor", "session"))
def test_start_waits_for_first_routes(tgen, driver, owed):
    cases.start_waits_for_first_routes(tgen, driver, owed)
