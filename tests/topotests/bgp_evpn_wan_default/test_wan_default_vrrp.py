#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
FRR is the firewall: the VTEPs fw1 and fw2 have the floating address as a set of
redundancy-mode vrrp, vrrpd holds the election, see wan_default_common.py for the
topology. fw1 is the active one.

Each has a static default route to the router in the WAN. The export policy of the
tenant gives it the floating address as next hop, and that is the gateway IP it is
advertised with, by the active and by the standby one alike.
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
    HOLD_TIME,
    VrrpdPair,
    case_default_route,
    case_handover,
    case_outage,
    case_prefix_routes_stay,
    case_restart,
    firewall_vtep,
    floating_set,
    start,
    stop,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

WHERE = {name: [name] for name in FIREWALLS}


def setup_module(mod):
    "Sets up the pytest environment"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, FIREWALLS, firewall_vtep, daemons=["vrrpd"])


def teardown_module(_mod):
    "Teardown the pytest environment"
    stop()


@pytest.fixture(name="pair", scope="module")
def fixture_pair():
    "The set with the floating address on both firewalls."
    tgen = get_topogen()
    for name in FIREWALLS:
        floating_set(tgen.gears[name], "vrrp")
    return VrrpdPair(tgen, FIREWALLS, WHERE)


def test_default_route(pair):
    case_default_route(pair)


def test_handover(pair, record_property):
    case_handover(pair, record_property, 1)


def test_handover_keeps_the_prefix_routes(pair):
    case_prefix_routes_stay(pair)


def test_firewall_dies(pair, record_property):
    """The active firewall goes from the fabric without a goodbye, the standby takes
    over before its session has run out. It comes back and takes the address again."""
    cables = [("fw1", "fw1-eth0")]
    away, back = ("fw2", HOLD_TIME + 3), ("fw1", 3)
    case_outage(pair, record_property, "fw1", cables, away, back, ("fw1",))


@pytest.mark.parametrize("daemon", ["bgpd", "zebra", "vrrpd"])
@pytest.mark.parametrize("name", ["fw1", "fw2", "edge"])
def test_restart(pair, record_property, name, daemon):
    if (name, daemon) == ("edge", "vrrpd"):
        pytest.skip("the edge runs no vrrpd")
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
