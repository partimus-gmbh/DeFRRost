#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The cases of hosts_cases.py against ports that are closed by hand (ByHand of
hosts_drivers.py). They show that the steps can be passed by a leaf that ends
its hosts, and that the checks see a leaf that only closes its port.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
import hosts_cases as cases
from hosts_drivers import BOTH, ByHand
from hosts_lab import hosts, put_row, says_to
from mode_lab import lab, within

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab(request)


@pytest.fixture(name="driver")
def fixture_driver(tgen):
    driver = ByHand(tgen)
    yield driver
    cases.clean_up(tgen, driver)


@pytest.fixture(name="only_closes")
def fixture_only_closes(tgen):
    driver = ByHand(tgen, rows_go=False)
    yield driver
    cases.clean_up(tgen, driver)


MODES = ("single-active", "all-active")


#
# what the checks see
#


def test_hosts_that_stay_are_seen(tgen, only_closes):
    "The port is closed and nobody ends its hosts: row, host and route are there."
    cases.start(tgen, only_closes, "single-active")
    says_to(tgen, "leaf1", *cases.TEN)
    within(5, cases.live_at(tgen, "leaf1", cases.TEN), "leaf1 has the hosts")
    only_closes.set("leaf2", preference=300)
    cases.stays(cases.live_at(tgen, "leaf1", cases.TEN), "the hosts of leaf1", 5)
    assert cases.ended(tgen, "leaf1", cases.TEN)() is not None


def test_a_row_that_makes_a_host_is_seen(tgen, only_closes):
    "A row at the closed port of the standby makes a host and a route."
    cases.start(tgen, only_closes, "single-active")
    some = hosts(10, 2, 41)
    for host in some:
        put_row(tgen.gears["leaf2"], host)
    within(5, cases.live_at(tgen, "leaf2", some), "leaf2 has the hosts")


#
# the cases
#


def test_hosts_end_with_their_vlan(tgen, driver):
    cases.hosts_end_with_their_vlan(tgen, driver)


def test_hosts_talk_while_their_vlans_move(tgen, driver):
    cases.hosts_talk_while_their_vlans_move(tgen, driver)


@pytest.mark.parametrize("seconds", (0.2, 1, 10))
def test_close_and_open_again(tgen, driver, seconds):
    cases.close_and_open_again(tgen, driver, seconds)


def test_silent_host_after_the_takeover(tgen, driver):
    cases.silent_host_after_the_takeover(tgen, driver)


@pytest.mark.parametrize("kind", ("dynamic", "static"))
def test_closed_port_teaches_nothing(tgen, driver, kind):
    cases.closed_port_teaches_nothing(tgen, driver, kind)


def test_host_comes_from_another_port(tgen, driver):
    cases.host_comes_from_another_port(tgen, driver)


@pytest.mark.parametrize("first", BOTH)
def test_mode_changes_with_hosts(tgen, driver, first):
    cases.mode_changes_with_hosts(tgen, driver, first)


def test_restart_finds_old_rows(tgen, driver):
    cases.restart_finds_old_rows(tgen, driver)


@pytest.mark.parametrize("mode", MODES)
def test_flaps_with_hosts(tgen, driver, mode):
    cases.flaps_with_hosts(tgen, driver, mode)


@pytest.mark.parametrize("mode", MODES)
def test_vlan_leaves_the_port(tgen, driver, mode):
    cases.vlan_leaves_the_port(tgen, driver, mode)


@pytest.mark.parametrize("mode", MODES)
def test_port_leaves_the_bridge(tgen, driver, mode):
    cases.port_leaves_the_bridge(tgen, driver, mode)


@pytest.mark.parametrize("mode", MODES)
def test_segment_comes_to_a_running_port(tgen, driver, mode):
    cases.segment_comes_to_a_running_port(tgen, driver, mode)


def test_bgpd_ends(tgen, driver):
    cases.bgpd_ends(tgen, driver)


def test_filter_of_somebody_else(tgen, driver):
    cases.filter_of_somebody_else(tgen, driver)


def test_another_node_forwards(tgen, driver):
    cases.another_node_forwards(tgen, driver)


@pytest.mark.parametrize(
    "change",
    (cases.moves_and_returns, cases.mode_and_back, cases.port_flaps),
    ids=("forwarder", "mode", "flap"),
)
def test_untouched_ports(tgen, driver, change):
    cases.untouched_ports(tgen, driver, "single-active", change)
