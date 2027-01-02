#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The wait of a graceful restart of bgpd ends although deferred routes go.

r1's bgpd waits in every table for the End-of-RIB of its neighbor r2 and
counts the destinations whose selection waits. r2 holds its End-of-RIB back
until the test has changed r1. Then zebra has to hear that the tables are
complete: a bridge domain that loses its VNI in the wait does not hold up its
end, nor does an Ethernet segment r1 shares with r2.
"""

import os
import sys

import pytest
from lib.mgmt_edit import edit_ok

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
from gr_complete_lib import (
    add_vxlan,
    DEFAULT_BGP,
    expect,
    Log,
    r1_mode,
    r2_end_of_rib,
    received,
    segment,
    segment_shared,
    session_up,
    session_without_r_bit,
    Size,
    start,
    start_bgpd,
    told,
    topology,
    VNIS,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

# r2 has no IPv4 unicast routes for r1: only r1's own are in that table
SIZE = Size(macs=3, nets=0)
# the selection deferral of r1: the timer is not what ends the waits here
LONG = 300


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = topology(request.module.__name__, SIZE)
    yield tgen
    tgen.stop_topology()


def restart(tgen):
    """r1's bgpd restarts, r2 holds its End-of-RIB back. Returns with the
    session Established, zebra's log from the start of bgpd on: its record of a
    graceful restart keeps "complete" from one to the next."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r2_end_of_rib(r2, False)
    r1.net.killRouterDaemons(["bgpd"])
    expect(session_up(tgen, False), "the session stays with bgpd stopped")
    log = Log(r1, "zebra")
    start_bgpd(r1)
    expect(session_without_r_bit(r1), "r1 is to wait for r2", count=90)
    return log


def test_start(tgen):
    "r1 is a restarter that waits for a long time."
    r1 = tgen.gears["r1"]
    start(tgen, SIZE)
    gr = {"graceful-restart": {"select-defer-time": LONG}}
    edit_ok(r1, "merge", DEFAULT_BGP, {"frr-bgp:bgp": gr})
    r1_mode(r1, "instances")
    expect(session_without_r_bit(r1), "the session as a restarter", count=60)


def bd300(r1, how, on):
    """r1's bridge domain bd300 has its VNI, or not: by its configuration
    ("service") or by its VXLAN device."""
    if how == "device":
        if on:
            add_vxlan(r1, 300)
        else:
            r1.cmd_raises("ip link del vxlan300")
        return
    path = "/frr-services:services/vpls[name='bd300']/domain[name='dc']"
    if not on:
        edit_ok(r1, "remove", path)
        return
    entry = {"name": "bd300", "domain": [{"name": "dc", "evpn": {"vni": 300}}]}
    doc = {"frr-services:services": {"vpls": [entry]}}
    edit_ok(r1, "merge", "/frr-services:services", doc)


@pytest.mark.parametrize("how", ["service", "device"])
def test_vni_goes_during_the_wait(tgen, how):
    """A bridge domain loses its VNI while the MACs of r2 in it are
    deferred: the End-of-RIB ends the wait."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    log = restart(tgen)
    expect(told(log, "default", "pending", "ipv4", "l2vpn"), "the wait", count=10)
    # the MACs, a multicast route for each VNI, the networks of RED
    expect(received(r1, len(VNIS) * (SIZE.macs + 1) + 2, 0), "r2's routes", count=30)
    complete = told(log, "default", "complete", "l2vpn")
    assert complete() is not None, "the wait is over before"
    bd300(r1, how, False)
    try:
        r2_end_of_rib(r2, True)
        expect(told(log, "default", "complete", "ipv4"), "End-of-RIB", count=30)
        expect(complete, "after End-of-RIB", count=30)
    finally:
        bd300(r1, how, True)


def test_segment_shared_with_the_neighbor(tgen):
    """r1 and r2 have a port of one Ethernet segment: r2's route of the segment
    does not hold up the end of the wait."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for router in (r1, r2):
        segment(router, True)
    try:
        expect(segment_shared(r1), "before the restart", count=60)
        log = restart(tgen)
        expect(told(log, "default", "pending", "ipv4", "l2vpn"), "the wait", count=10)
        expect(segment_shared(r1), "during the wait", count=60)
        complete = told(log, "default", "complete", "l2vpn")
        assert complete() is not None, "the wait is over before"
        r2_end_of_rib(r2, True)
        expect(told(log, "default", "complete", "ipv4"), "End-of-RIB", count=30)
        expect(complete, "after End-of-RIB", count=30)
    finally:
        for router in (r1, r2):
            segment(router, False)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
