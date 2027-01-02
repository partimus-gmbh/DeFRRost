#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The policies and prefix lists of /policy that pimd asks. See pim_policy_cases.py.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
import pim_policy_cases as cases
from lib.topogen import Topogen

pytestmark = [pytest.mark.mgmtd, pytest.mark.pimd]

FAMILY = cases.Family(
    show="ip",
    block="router pim",
    served="239.1.1.1",
    other="239.2.1.1",
    ranges=("239.1.0.0/16", "239.2.0.0/16", "239.0.0.0/8"),
    ssm=(
        ("239.9.0.0/16", "239.9.1.1"),
        ("239.8.0.0/16", "239.8.1.1"),
        "232.1.1.1",
    ),
    r1=lambda address: address == "192.0.2.1",
    r1_range="192.0.2.0/24",
)


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "%s/frr.conf" % name))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    "Test if routers are still running, otherwise skip tests"
    if tgen.routers_have_failure():
        pytest.skip("skipped because of previous test failure")


def test_start(tgen):
    cases.start(tgen, FAMILY)


def test_ssm_range(tgen):
    cases.ssm_range(tgen, FAMILY)


def test_ssm_receivers(tgen):
    cases.ssm_receivers(tgen, FAMILY)


def test_join_filter(tgen):
    cases.join_filter(tgen, FAMILY)


def test_join_filter_refused(tgen):
    cases.join_filter_refused(tgen, FAMILY)


def test_neighbor_filter(tgen):
    cases.neighbor_filter(tgen, FAMILY)


def test_rp_list_changes(tgen):
    cases.rp_list_changes(tgen, FAMILY)


def test_rp_list_goes(tgen):
    cases.rp_list_goes(tgen, FAMILY)


def test_memory_leak(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
