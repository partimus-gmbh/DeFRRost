#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The switch below a single-active segment whose bridge at the leaves does not filter
VLANs: that is one bridge domain, and the switch is taught it once and without a tag.
The steps are in teach_cases.py, the picture in mode_lab.py.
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
from mode_lab import lab, one_domain_setup

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab(request, setup=one_domain_setup)


@pytest.fixture(name="driver")
def fixture_driver(tgen):
    yield Configured(tgen)
    mode_cases.clean_up(tgen)


def test_one_domain_is_taught_once(tgen, driver):
    cases.is_taught_untagged(tgen, driver)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
