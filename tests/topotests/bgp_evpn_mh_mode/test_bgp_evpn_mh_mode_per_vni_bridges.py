#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Single-active on a VXLAN device for each VNI, each in a bridge of its own that does
not filter, with a VLAN sub-interface of the segment's port: both leaves stay closed.
The steps are in per_vni_cases.py, the picture in mode_lab.py.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
import per_vni_cases as cases
from mode_lab import end_the_loops, lab

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab(request, setup=cases.bridges_setup)


def test_sub_interfaces_stay_closed(tgen):
    end_the_loops(tgen)
    cases.sub_interfaces_stay_closed(tgen)


def test_zebra_tells_it(tgen):
    cases.sub_interfaces_are_told(tgen)
