#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The pair of devices that zebra makes for the switches below its single-active segments.
The steps are in teach_pair_cases.py, the picture in mode_lab.py.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
import mode_cases
import teach_pair_cases as cases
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


def test_pair_follows_the_segments(tgen, driver):
    cases.follows_the_segments(tgen, driver)


def test_pair_outlives_zebra(tgen, driver):
    cases.outlives_zebra(tgen, driver)


def test_pair_is_removed_by_the_next_zebra(tgen, driver):
    cases.is_removed_by_the_next(tgen, driver)


@pytest.mark.parametrize("how", sorted(cases.HOW))
def test_pair_comes_back(tgen, driver, how):
    cases.comes_back(tgen, driver, how)


@pytest.mark.parametrize("what", ("device", "marks"))
def test_somebody_else_has_the_name(tgen, driver, what):
    cases.is_somebody_elses(tgen, driver, what)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
