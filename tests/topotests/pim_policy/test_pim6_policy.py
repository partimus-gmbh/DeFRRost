#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The policies and prefix lists of /policy that pim6d asks. See pim_policy_cases.py.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
import pim_policy_cases as cases
from lib import topotest
from lib.topogen import Topogen

pytestmark = [pytest.mark.mgmtd, pytest.mark.pim6d]

FAMILY = cases.Family(
    show="ipv6",
    block="router pim6",
    served="ff1e:1::1",
    other="ff1e:2::1",
    ranges=("ff1e:1::/32", "ff1e:2::/32", "ff1e::/16"),
    ssm=(
        ("ff1e:9::/32", "ff1e:9::1"),
        ("ff1e:8::/32", "ff1e:8::1"),
        "ff3e::1",
    ),
    r1=lambda address: address.startswith("fe80:"),
    r1_range="fe80::/10",
)


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_pimv6():
        pytest.skip("platform does not support PIMv6")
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
