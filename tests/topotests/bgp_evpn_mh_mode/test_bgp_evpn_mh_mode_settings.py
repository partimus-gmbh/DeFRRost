#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The mode of an Ethernet segment beside its other settings: the segment taken
out of service, and each setting that says something about the election or the
A-D routes. The steps are in mode_cases.py.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import config, edits_ok

import mode_cases as cases
from downstream import ES_PORT
from mode_drivers import BOTH, Configured
from mode_lab import (
    closed,
    configure,
    known_unicast_passes,
    lab,
    no_segment,
    single_device_setup,
    within,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

MULTIHOMING = "/frr-services:services/domain[name='dc']/evpn/multihoming"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab(request, setup=single_device_setup)


@pytest.fixture(name="driver")
def fixture_driver(tgen):
    yield Configured(tgen)
    for name in BOTH:
        for setting in ("ead-evi-send", "ead-evi-receive"):
            domain_setting(tgen, name, setting, None)
        bypass(tgen, name, False)
    cases.clean_up(tgen)


def domain_setting(tgen, name, setting, value):
    path = "%s/%s" % (MULTIHOMING, setting)
    edit = ("remove", path, None)
    if value:
        edit = ("merge", path, {"frr-services:" + setting: value})
    edits_ok(tgen.gears[name], [edit])


def bypass(tgen, name, on):
    line = "%sevpn mh bypass" % ("" if on else "no ")
    config(
        tgen.gears[name],
        "configure terminal\ninterface %s\n%s\nend\n" % (ES_PORT, line),
    )


def test_no_entry_is_an_ordinary_port(tgen, driver):
    "The entry of leaf1 is deleted: its routes go and its port stays open."
    cases.start(tgen, driver)
    no_segment(tgen.gears["leaf1"])
    driver.withdrawn("leaf1")
    within(20, known_unicast_passes(tgen, "leaf1"), "an ordinary port")
    configure(tgen.gears["leaf1"])


@pytest.mark.parametrize(
    "mode", (None, "single-active"), ids=("unset", "single-active")
)
def test_admin_state(tgen, driver, mode):
    cases.admin_state(tgen, driver, mode)


def test_disable_then_delete(tgen, driver):
    cases.disable_then_delete(tgen, driver)


@pytest.mark.parametrize("value", ("enable", "disable"))
@pytest.mark.parametrize("setting", ("ead-evi-send", "ead-evi-receive"))
def test_with_the_routes_per_evi(tgen, driver, setting, value):
    """ead-evi-send disable does not hold for a single-active segment, and
    ead-evi-receive is a word about remote segments."""

    def change(_driver):
        for name in BOTH:
            domain_setting(tgen, name, setting, value)

    cases.with_other_settings(tgen, driver, change)


def test_with_bypass(tgen, driver):
    "The bypass of LACP does not open the port of a single-active segment."

    def change(_driver):
        for name in BOTH:
            bypass(tgen, name, True)

    cases.with_other_settings(tgen, driver, change)


def test_bypass_goes_after_disable(tgen, driver):
    "Nor does it open one that is out of service, whichever came first."
    cases.start(tgen, driver)
    bypass(tgen, "leaf1", True)
    driver.set("leaf1", admin_state="disable")
    within(10, closed(tgen, "leaf1"), "out of service with bypass")
    bypass(tgen, "leaf1", False)
    bypass(tgen, "leaf1", True)
    within(10, closed(tgen, "leaf1"), "bypass on again")


@pytest.mark.parametrize(
    "election",
    (
        {"algorithm": "modulo"},
        {"algorithm": "hrw"},
        {"algorithm": "preference"},
        {"algorithm": "lowest-preference"},
        {"preference": 100, "non-revertive": True},
        pytest.param({"ac-influenced": True}, id="ac-influenced"),
        pytest.param({"ac-influenced": False}, id="no-ac-influenced"),
    ),
    ids=lambda election: "-".join(str(v) for v in election.values()),
)
def test_with_each_election(tgen, driver, election):
    "Each VLAN has one forwarder with each algorithm, also of equal preference."

    def change(each):
        for name in BOTH:
            each.set(name, df_election=dict(election))

    cases.with_other_settings(tgen, driver, change)


@pytest.mark.parametrize(
    "settings",
    ({"mode": "single-active"}, {"admin_state": "disable"}),
    ids=("single-active", "disable"),
)
def test_closed_port_waits_for_bgpd(tgen, driver, settings):
    cases.closed_port_waits_for_bgpd(tgen, driver, settings)


@pytest.mark.parametrize("graceful", (False, True), ids=("plain", "graceful"))
def test_closed_port_waits_for_bgpd_that_stopped(tgen, driver, graceful):
    cases.closed_port_waits_for_bgpd_that_stopped(tgen, driver, graceful)


def test_closed_port_outlives_zebra(tgen, driver):
    cases.closed_port_outlives_zebra(tgen, driver)
