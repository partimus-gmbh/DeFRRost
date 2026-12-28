#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
External firewalls with keepalived, fw1 behind leaf1 and fw2 behind leaf2, see
wan_default_common.py for the topology. fw1 is the active one.

keepalived gives the floating address the MAC of VRRP (use_vmac) or the
firewall's own one. Without use_vmac the address changes its MAC with each
failover.

Each leaf has a static default route to the floating address and advertises it
with its next hop as gateway IP.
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
    FAMILIES,
    FIREWALLS,
    KeepalivedPair,
    MASTER_DOWN,
    VTEP,
    case_default_route,
    case_handover,
    case_outage,
    case_prefix_routes_stay,
    case_restart,
    default_hops,
    firewall_host,
    floating_routes,
    keepalived,
    leaf_dataplane,
    links,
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
    case_prefix_routes_stay(pair)


def test_firewall_dies(pair, record_property):
    """leaf1 loses the link to the active firewall and withdraws the MAC/IP route
    before the standby has taken over. The firewall comes back and takes the address
    again."""
    cables = [("leaf1", "leaf1-eth1")]
    away, back = ("fw2", MASTER_DOWN + 2), ("fw1", 1)
    case_outage(pair, record_property, "fw1", cables, away, back)


def test_leaf_goes(pair, record_property):
    """The leaf of the active firewall goes without a goodbye and comes back. Its
    routes stay until its session runs out, which nobody waits for: the edge and
    leaf2 have a newer one of the floating address when the other firewall has it."""
    cables = [("leaf1", "leaf1-eth0", "leaf1-eth1")]
    away, back = ("fw2", MASTER_DOWN + 2), ("fw1", MASTER_DOWN + 2)
    case_outage(pair, record_property, "leaf1", cables, away, back, ("leaf1",))


def test_address_leaves_a_dead_leaf(pair):
    """leaf1 goes with the active firewall behind it. Its MAC/IP routes stay until its
    session has run out, leaf2 announces the floating address with a higher MAC
    Mobility sequence before that. The edge sends to leaf2 alone from then on: the
    sequence says which of the two routes is the old one."""
    pair.settled()
    leaf1, spine, edge = (pair.tgen.gears[name] for name in ("leaf1", "spine", "edge"))
    both = dict.fromkeys(FAMILIES, {VTEP["leaf1"], VTEP["leaf2"]})
    links(leaf1, False, "leaf1-eth0", "leaf1-eth1")
    try:
        ok, got = topotest.run_and_expect(
            lambda: floating_routes(spine), both, count=80, wait=0.25
        )
        assert ok, "the routes of both leaves are not there at one time: %s" % got
        topotest.expect_within(
            lambda: default_hops(edge),
            dict.fromkeys(FAMILIES, {VTEP["leaf2"]}),
            2,
            "the default route of the edge to leaf2 alone",
        )
    finally:
        links(leaf1, True, "leaf1-eth0", "leaf1-eth1")
        pair.settled()


@pytest.mark.parametrize("daemon", ["bgpd", "zebra"])
@pytest.mark.parametrize("name", ["leaf1", "leaf2", "edge"])
def test_restart(pair, record_property, name, daemon):
    case_restart(pair, record_property, name, daemon, 30)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
