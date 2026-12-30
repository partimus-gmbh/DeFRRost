#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Tenants with a domain id of D-PATH (RFC 10039) that import from each other on two
leaves: hosts reach a prefix that is there, and a prefix that is withdrawn goes from
every tenant. Only the leaves that leak have ids. fabric.py has the leaves, the pairs
and what differs between them.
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
    "unset",
    "crossed",
    "border",
    "borders",
    "everywhere",
    "direct",
    "own-ases",
    "borders-two-as",
    "everywhere-gateway-ip",
)
FABRIC = fabric.Fabric("mesh", PAIRS, ids="leaking")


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
    return cases.withdraw_and_watch(get_topogen(), FABRIC)


@pytest.mark.parametrize("family", fabric.FAMILIES)
@pytest.mark.parametrize("pair", FABRIC.pairs)
def test_hosts_reach_it(seen, pair, family):
    cases.hosts_reach_it(seen, pair, family)


@pytest.mark.parametrize("family", fabric.FAMILIES)
@pytest.mark.parametrize("pair", FABRIC.pairs)
def test_prefix_goes(seen, pair, family):
    cases.prefix_goes(seen, pair, family)


@pytest.mark.parametrize("family", fabric.FAMILIES)
@pytest.mark.parametrize("pair", FABRIC.pairs)
def test_traffic_does_not_go_round(seen, pair, family):
    cases.traffic_does_not_go_round(seen, pair, family)


def test_updates_end(seen):
    cases.updates_end(seen)
