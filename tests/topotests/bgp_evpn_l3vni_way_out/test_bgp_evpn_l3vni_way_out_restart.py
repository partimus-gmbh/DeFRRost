#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The routed interface of an L3VNI is replaced while bgpd restarts.

zebra keeps the routes of a bgpd that restarts gracefully. They follow the
L3VNI's routed interface without it, and all is as before once it is back.
Each case has a topology of its own, so none starts in the restart of the one
before. The topology is in way_out.py.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
import way_out as wo
from lib import topotest
from lib.topolog import logger
from way_out import HOST, PREFIX, VLAN, WAYS

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.evpn,
    pytest.mark.fpm,
    pytest.mark.mgmtd,
    pytest.mark.staticd,
]


@pytest.fixture(name="tgen")
def fixture_tgen(request):
    if not topotest.platform_has_vrf() or not topotest.platform_has_evpn():
        pytest.skip("platform does not support VRF or EVPN")
    tgen = wo.start(request.module.__name__)
    yield tgen
    tgen.stop_topology()


@pytest.fixture(name="leaf")
def fixture_leaf(tgen):
    return tgen.gears["leaf1"]


@pytest.mark.parametrize("way", ["deleted_and_made", "filter_with_prepared_vlans"])
@pytest.mark.parametrize("kind", ["prefix", "group"])
def test_routes_follow_while_bgpd_restarts(tgen, leaf, way, kind):
    "zebra holds the routes of a bgpd that restarts, they follow without it"
    before, change, after = WAYS[way]
    table = PREFIX if kind == "prefix" else HOST
    wo.layout(tgen, before)
    wo.stop_bgpd(tgen)
    change(leaf)
    wo.soon(lambda: wo.instance(leaf), ("Up", after), "the L3VNI has its new SVI")
    wo.leave_by(leaf, "red", table[4] + table[6], after)
    assert wo.routers_on(leaf, after) == ["10.0.0.2", "10.0.0.3"]
    wo.start_bgpd(tgen)
    wo.converged(tgen, after)


def test_other_bridge_while_bgpd_restarts(tgen, leaf):
    """The router MACs of an L3VNI end with its bridge and come back with
    bgpd's routes: after its restart all routes leave by the new SVI."""
    before, change, after = WAYS["other_bridge"]
    wo.layout(tgen, before)
    wo.stop_bgpd(tgen)
    change(leaf)
    wo.soon(lambda: wo.instance(leaf), ("Up", after), "the L3VNI has its new SVI")
    logger.info("without bgpd: routers %s", wo.routers_on(leaf, after))
    wo.start_bgpd(tgen)
    wo.converged(tgen, after)


@pytest.mark.parametrize("version", [4, 6])
def test_reason_in_the_show(tgen, leaf, version):
    "a route that zebra keeps names the reason it is not active"
    wo.layout(tgen, VLAN)
    prefix = PREFIX[version][0]
    wo.stop_bgpd(tgen)
    wo.run(leaf, f"ip link del {VLAN}")
    wo.soon(lambda: wo.instance(leaf)[0], "Down", "the L3VNI without an SVI")
    wo.soon(
        lambda: (wo.held_route(leaf, prefix) or {}).get("active", False),
        False,
        f"{prefix} is not active",
    )
    hop = wo.held_route(leaf, prefix)
    assert hop is not None, f"{prefix}: BGP's route is gone"
    assert hop.get("evpnInactiveReason") == "no-svi", f"no reason: {hop}"
