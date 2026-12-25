#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A single-active segment at the port of a bridge that does not filter VLANs. Such a
bridge is one bridge domain with one EVI, so the port is open as a whole or closed
as a whole: for each frame, whatever tag it has. The frames that pass are counted
in both directions.
"""

import os
import signal
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
import mode_cases as cases
from mode_cases import BOTH
from mode_drivers import Configured
from mode_lab import (
    VLANS,
    closed,
    is_closed,
    is_open,
    known_unicast_passes,
    lab,
    one_domain_setup,
    one_forwarder,
    openings,
    run,
    text,
    within,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

BGPD_PID = "/var/run/frr/bgpd.pid"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab(request, setup=one_domain_setup)


@pytest.fixture(name="driver")
def fixture_driver(tgen):
    yield Configured(tgen)
    filtering(tgen, "leaf1", 0)
    cases.clean_up(tgen)


def filtering(tgen, name, value):
    run(tgen.gears[name], "ip link set br0 type bridge vlan_filtering %d" % value)


def open_in(tgen, name, *vlans):
    "A check: these VLANs are open at the port of the leaf and the others are closed."

    def check():
        got = openings(tgen, (name,))
        right = all(
            is_open(ways) if vlan in vlans else is_closed(ways)
            for vlan, ways in got[name].items()
        )
        return None if right else text(got)

    return check


def test_all_active_is_open(tgen, driver):
    "Without a mode both ports let every frame in and known unicast out."
    cases.start(tgen, driver)
    within(20, known_unicast_passes(tgen, *BOTH), "both ports are open")


def test_standby_is_closed_as_a_whole(tgen, driver):
    "The port of the forwarder is open for each tag, the other one for none."
    cases.start(tgen, driver)
    for name in BOTH:
        driver.set(name, mode="single-active")
    within(30, closed(tgen, "leaf2"), "the standby is closed")
    within(30, one_forwarder(tgen, "leaf1"), "leaf1 forwards")


def test_forwarder_leaves(tgen, driver):
    "The cable of the forwarder is pulled: the other port opens as a whole."
    cases.start(tgen, driver, "single-active")
    cases.link(tgen, driver, "leaf1", "down")
    within(15, open_in(tgen, "leaf2", *VLANS), "leaf2 forwards")
    cases.link(tgen, driver, "leaf1", "up")
    within(30, one_forwarder(tgen, "leaf1"), "leaf1 forwards again")


def test_filtering_is_switched(tgen, driver):
    """The bridge of the forwarder begins to filter: its port is open for the VLAN of
    the EVI alone. And it ends again: the port is open as a whole."""
    cases.start(tgen, driver, "single-active")
    filtering(tgen, "leaf1", 1)
    within(30, open_in(tgen, "leaf1", VLANS[0]), "one VLAN is open")
    filtering(tgen, "leaf1", 0)
    within(30, open_in(tgen, "leaf1", *VLANS), "the port is open as a whole")


@pytest.mark.parametrize("value", (1, 0))
def test_filtering_is_switched_without_bgpd(tgen, driver, value):
    """What was open was so for another form of the bridge: while bgpd does not answer,
    the port is closed for every frame."""
    cases.start(tgen, driver, "single-active")
    if not value:
        filtering(tgen, "leaf1", 1)
        within(30, open_in(tgen, "leaf1", VLANS[0]), "one VLAN is open")
    leaf1 = tgen.gears["leaf1"]
    assert leaf1.signal_locked_pidfile(BGPD_PID, signal.SIGSTOP)
    try:
        filtering(tgen, "leaf1", value)
        within(10, closed(tgen, "leaf1"), "the port is closed")
    finally:
        assert leaf1.signal_locked_pidfile(BGPD_PID, signal.SIGCONT)
    vlans = VLANS[:1] if value else VLANS
    within(60, open_in(tgen, "leaf1", *vlans), "bgpd has answered")
