#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Two tenants with an AS each that import from each other, in an iBGP fabric whose
neighbors all have allow-own-as "unlimited" in EVPN. The number is about the AS of
the fabric: a tenant takes no route with its own AS in the path, so a withdrawn
prefix goes, no packet goes round and no node sends UPDATE messages without end.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from bgp_evpn_leak_dead_prefix import cases, fabric

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

PAIRS = (
    "everywhere-own-ases",
    "own-ases",
    "crossed-own-ases",
    "borders-own-ases",
    "direct-own-ases",
)


class Unlimited(fabric.Fabric):
    def default_bgp(self, node):
        out = super().default_bgp(node)
        for neighbor in out["neighbor"]:
            neighbor["address-family"]["l2vpn-evpn"]["allow-own-as"] = "unlimited"
        return out


FABRIC = Unlimited("mesh", PAIRS)


def setup_module(mod):
    if not topotest.platform_has_vrf() or not topotest.platform_has_evpn():
        pytest.skip("platform does not support VRF or EVPN")
    tgen = Topogen(FABRIC.build, mod.__name__)
    tgen.start_topology()
    FABRIC.start(tgen)


def teardown_module(_mod):
    get_topogen().stop_topology()


@pytest.fixture(name="back", scope="module")
def fixture_back():
    return cases.ways_back(get_topogen(), FABRIC)


@pytest.fixture(name="seen", scope="module")
def fixture_seen(back):
    assert back
    return cases.withdraw_and_watch(get_topogen(), FABRIC)


@pytest.mark.parametrize("family", fabric.FAMILIES)
@pytest.mark.parametrize("pair", PAIRS)
def test_no_load_is_shared_with_a_leaked_copy(back, seen, pair, family):
    cases.no_load_is_shared_with_a_leaked_copy(back, seen, pair, family)


@pytest.mark.parametrize("family", fabric.FAMILIES)
@pytest.mark.parametrize("pair", PAIRS)
def test_hosts_reach_it(seen, pair, family):
    cases.hosts_reach_it(seen, pair, family)


@pytest.mark.parametrize("family", fabric.FAMILIES)
@pytest.mark.parametrize("pair", PAIRS)
def test_prefix_goes(seen, pair, family):
    cases.prefix_goes(seen, pair, family)


@pytest.mark.parametrize("family", fabric.FAMILIES)
@pytest.mark.parametrize("pair", PAIRS)
def test_traffic_does_not_go_round(seen, pair, family):
    cases.traffic_does_not_go_round(seen, pair, family)


def test_updates_end(seen):
    cases.updates_end(seen)
