#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The firewalls are hosts with keepalived, each behind one leaf, as in
test_wan_default_external.py, and each leaf originates its default route:
originate-default-route with an export-route-map that sets the floating address as
gateway IP. No route of the tenant is advertised.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.topogen import get_topogen

from wan_default_common import (
    FIREWALLS,
    KeepalivedPair,
    MASTER_DOWN,
    case_default_route,
    case_handover,
    case_outage,
    case_prefix_routes_stay,
    case_restart,
    firewall_host,
    keepalived,
    leaf_dataplane,
    originate_floating,
    start,
    stop,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

LEAVES = ("leaf1", "leaf2")
WHERE = {"fw1": ["leaf1"], "fw2": ["leaf2"]}


def _lan(tgen):
    for leaf, name in zip(LEAVES, FIREWALLS):
        tgen.add_link(
            tgen.gears[leaf], tgen.gears[name], leaf + "-eth1", name + "-eth0"
        )


def setup_module(mod):
    "Sets up the pytest environment"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(
        mod, LEAVES, lambda leaf: leaf_dataplane(leaf, [leaf.name + "-eth1"]), _lan
    )
    for name in FIREWALLS:
        firewall_host(tgen.gears[name], name + "-eth0")
    originate_floating(*(tgen.gears[name] for name in LEAVES))


def teardown_module(_mod):
    "Teardown the pytest environment"
    stop()


@pytest.fixture(name="pair", scope="module", params=["vmac", "own-mac"])
def fixture_pair(request):
    "keepalived on both firewalls."
    tgen = get_topogen()
    speakers = {}
    try:
        for name in FIREWALLS:
            speakers[name] = keepalived(
                tgen.gears[name], name + "-eth0", request.param == "vmac"
            )
        yield KeepalivedPair(tgen, LEAVES, WHERE, speakers)
    finally:
        for speaker in speakers.values():
            speaker.stop()


def test_default_route(pair):
    case_default_route(pair)


def test_handover(pair, record_property):
    case_handover(pair, record_property, 1)


def test_handover_keeps_the_prefix_routes(pair):
    """The originated default route hangs on no route of the leaf, so the leaf that
    finds the floating address elsewhere has nothing to send again."""
    case_prefix_routes_stay(pair)


def test_firewall_dies(pair, record_property):
    """leaf1 loses the link to the active firewall and withdraws the MAC/IP route
    before the standby has taken over. The firewall comes back and takes the address
    again."""
    cables = [("leaf1", "leaf1-eth1")]
    away, back = ("fw2", MASTER_DOWN + 2), ("fw1", 1)
    case_outage(pair, record_property, "fw1", cables, away, back)


@pytest.mark.parametrize("name", ["leaf1", "leaf2", "edge"])
def test_restart_of_bgpd(pair, record_property, name):
    case_restart(pair, record_property, name, "bgpd", 30)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
