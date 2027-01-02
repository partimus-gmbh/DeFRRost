#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The preference of a single-active segment changes while frames run, on one external
VXLAN device: what the other test_bgp_evpn_mh_mode_per_vni*.py are measured by.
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
from mode_lab import lab, single_device_setup

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab(request, setup=single_device_setup)


@pytest.fixture(name="driver")
def fixture_driver(tgen):
    yield Configured(tgen)
    mode_cases.clean_up(tgen)


def test_preference_moves_it(tgen, driver):
    cases.preference_moves_it(tgen, driver)
