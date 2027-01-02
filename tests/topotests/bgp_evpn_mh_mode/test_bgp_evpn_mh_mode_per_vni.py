#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Single-active on a VXLAN device for each VNI, all in one bridge that filters by VLAN:
one leaf opens a VLAN, also after the forwarder has failed or the preference changed.
The steps are in per_vni_cases.py, the picture in mode_lab.py.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
import mode_cases
import per_vni_cases as cases
from mode_drivers import Configured
from mode_lab import lab, leaf_setup

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab(request, setup=leaf_setup)


@pytest.fixture(name="driver")
def fixture_driver(tgen):
    yield Configured(tgen)
    mode_cases.clean_up(tgen)


def test_each_frame_comes_once(tgen, driver):
    cases.each_frame_comes_once(tgen, driver)


def test_single_active_is_the_way_out(tgen, driver):
    cases.single_active_is_the_way_out(tgen, driver)


def test_preference_moves_it(tgen, driver):
    cases.preference_moves_it(tgen, driver)


@pytest.mark.parametrize("how", ("port", "bgpd", "killed", "node", "disable"))
def test_forwarder_fails(tgen, driver, how):
    cases.forwarder_fails(tgen, driver, how)


@pytest.mark.parametrize("stays", (False, True))
def test_maintenance(tgen, driver, stays):
    cases.maintenance(tgen, driver, stays)


@pytest.mark.parametrize("stays", (False, True))
def test_maintenance_by_worse_preferences(tgen, driver, stays):
    cases.maintenance_by_worse_preferences(tgen, driver, stays)


@pytest.mark.parametrize("stays", (False, True))
def test_preference_goes_first(tgen, driver, stays):
    cases.preference_goes_first(tgen, driver, stays)
