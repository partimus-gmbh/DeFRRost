#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Two tenants with an AS each that import from each other, in a fabric with an AS for each leaf, where a
policy allows every own AS without a limit: a prefix comes and goes 20 times
(by_policy.py).
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from bgp_evpn_leak_dead_prefix import by_policy, cases, fabric

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

FABRIC = by_policy.ByPolicy("ebgp", by_policy.PAIRS)


def setup_module(mod):
    if not topotest.platform_has_vrf() or not topotest.platform_has_evpn():
        pytest.skip("platform does not support VRF or EVPN")
    tgen = Topogen(FABRIC.build, mod.__name__)
    tgen.start_topology()
    FABRIC.start(tgen)


def teardown_module(_mod):
    get_topogen().stop_topology()


@pytest.fixture(name="seen", scope="module")
def fixture_seen():
    return by_policy.seen_behind_the_last_time(get_topogen(), FABRIC)


@pytest.mark.parametrize("family", fabric.FAMILIES)
@pytest.mark.parametrize("pair", by_policy.PAIRS)
def test_prefix_comes_back(seen, pair, family):
    by_policy.comes_back(seen, pair, family)


@pytest.mark.parametrize("family", fabric.FAMILIES)
@pytest.mark.parametrize("pair", by_policy.PAIRS)
def test_prefix_goes(seen, pair, family):
    cases.prefix_goes(seen, pair, family)


def test_no_own_as_from_the_other_tenant(seen):
    by_policy.no_own_as_from_the_other_tenant(seen)


def test_updates_end(seen):
    cases.updates_end(seen)
