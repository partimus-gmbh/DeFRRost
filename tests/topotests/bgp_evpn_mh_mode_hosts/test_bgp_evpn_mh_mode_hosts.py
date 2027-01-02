#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The hosts behind a segment with mode single-active: they end with their VLAN,
a closed port teaches nothing, and an open one learns from frames.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
import hosts_cases as cases
from hosts_drivers import BOTH, Configured
from mode_lab import lab

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab(request)


@pytest.fixture(name="driver")
def fixture_driver(tgen):
    driver = Configured(tgen)
    yield driver
    cases.clean_up(tgen, driver)


MODES = ("single-active",)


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


def test_host_of_the_peer_stays(tgen, driver):
    cases.host_of_the_peer_stays(tgen, driver)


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
