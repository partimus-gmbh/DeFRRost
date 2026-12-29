#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Two tenants import from each other and share the load between paths of different
neighbor ASes, and each has a customer router of its own, at two leaves. The third
leaf has in each tenant the route to its own router and a copy of the other one,
all equal but for the router ID of the leaf they come from.

The best path of s is its own route, so s uses that one alone. The best path of t is
the copy, and its own route shares the load with it.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from bgp_evpn_leak_dead_prefix import customers, fabric

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

PAIR = "two-leaves-third-any-as"
FABRIC = customers.Customers((PAIR,))
THIRD = "leaf3"


def setup_module(mod):
    if not topotest.platform_has_vrf() or not topotest.platform_has_evpn():
        pytest.skip("platform does not support VRF or EVPN")
    tgen = Topogen(FABRIC.build, mod.__name__)
    tgen.start_topology()
    FABRIC.start(tgen)


def teardown_module(_mod):
    FABRIC.stop()
    get_topogen().stop_topology()


@pytest.fixture(name="paths", scope="module")
def fixture_paths():
    tgen = get_topogen()
    FABRIC.settled(tgen)
    return FABRIC.paths(tgen)


def used(paths, side, family, to):
    "The tenants whose routes carry what side of the third leaf sends."
    kernel = paths[(PAIR, family, to)][(THIRD, side)]["kernel"]
    return fabric.tenants_on_the_way(PAIR, kernel)


@pytest.mark.parametrize("to", customers.TO)
@pytest.mark.parametrize("family", fabric.FAMILIES)
def test_own_best_path_is_used_alone(paths, family, to):
    assert used(paths, "s", family, to) == {"s"}


@pytest.mark.parametrize("to", customers.TO)
@pytest.mark.parametrize("family", fabric.FAMILIES)
def test_leaked_best_path_shares_with_the_own_route(paths, family, to):
    assert used(paths, "t", family, to) == {"s", "t"}
