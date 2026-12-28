#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The switch below a single-active segment learns anew when its VLANs move to the other
leaf: its links stay up, so without a word of the new forwarder it goes on sending to
the old one what is for the gateway and for the hosts behind the network. The steps
are in teach_cases.py, the picture in mode_lab.py.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
import mode_cases
import teach_cases as cases
from mode_drivers import Configured
from mode_lab import lab, single_device_setup
from per_vni_cases import fails, returns

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab(request, setup=single_device_setup)


@pytest.fixture(name="driver")
def fixture_driver(tgen):
    yield Configured(tgen)
    mode_cases.clean_up(tgen)


def test_preference_moves_the_vlans(tgen, driver):
    cases.is_taught(
        tgen,
        driver,
        lambda: driver.set("leaf2", preference=300),
        lambda: driver.set("leaf2", preference=None),
        order=False,
    )


def test_forwarder_fails(tgen, driver):
    "bgpd of the forwarder is killed. Its port closes, and its link stays up."
    cases.is_taught(
        tgen,
        driver,
        lambda: fails(tgen, driver, "killed"),
        lambda: returns(tgen, driver, "killed"),
    )


def test_vlan_loses_its_tag(tgen, driver):
    cases.follows_the_tag(tgen, driver)


def test_all_active_teaches_nothing(tgen, driver):
    cases.nothing_is_taught(tgen, driver)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
