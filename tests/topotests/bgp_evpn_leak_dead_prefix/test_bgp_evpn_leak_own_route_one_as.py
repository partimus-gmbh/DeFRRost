#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Own routes and leaked copies in a fabric with one AS for all leaves and their
tenants, which take routes with it (allow-own-as): own_route.py. What a tenant has
from another leaf, itself or by the other tenant, has its own AS in the path.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from bgp_evpn_leak_dead_prefix import fabric, own_route

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

FABRIC = fabric.Fabric("one-as", own_route.EXTERNAL_PAIRS)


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
    return own_route.seen_in_every_step(get_topogen(), FABRIC)


@pytest.mark.parametrize("family", fabric.FAMILIES)
@pytest.mark.parametrize("pair", own_route.EXTERNAL_PAIRS)
@pytest.mark.parametrize("step", own_route.STEPS)
def test_own_route_is_best(seen, step, pair, family):
    own_route.own_route_is_best(FABRIC, seen[step], pair, family)


@pytest.mark.parametrize("family", fabric.FAMILIES)
@pytest.mark.parametrize("pair", own_route.EXTERNAL_PAIRS)
@pytest.mark.parametrize("step", own_route.STEPS)
def test_own_route_is_used_alone(seen, step, pair, family):
    own_route.own_route_is_used_alone(seen[step], pair, family)


@pytest.mark.parametrize("family", fabric.FAMILIES)
@pytest.mark.parametrize("pair", own_route.EXTERNAL_PAIRS)
@pytest.mark.parametrize("step", own_route.STEPS)
def test_answers_have_one_way(seen, step, pair, family):
    own_route.answers_have_one_way(FABRIC, seen[step], pair, family)


@pytest.mark.parametrize("family", fabric.FAMILIES)
@pytest.mark.parametrize("pair", own_route.EXTERNAL_PAIRS)
@pytest.mark.parametrize("step", own_route.STEPS)
def test_hosts_reach_it(seen, step, pair, family):
    own_route.hosts_reach_it(seen[step], pair, family)
