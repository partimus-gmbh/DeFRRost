#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A leaf's bgpd ends without a goodbye and starts again, with graceful
restart: what a host loses that reaches a customer of the leaf's tenant.

The leaf and its neighbors keep the routes of before, so nothing may be
lost while bgpd is away, nor when it is back. The sessions of r1 come up
again in one of three orders:

- at_once: every session as soon as it can.
- customer_late: the one to c1 LATE seconds after the fabric's.
- one_away: as customer_late, and one more neighbor of the tenant does not
  come, so that the tenant's selection waits for select-defer-time.

The ways to the prefix of c1:

- fabric: h3 reaches it by r1's type 5 route.
- leak: hb reaches it by the route that the VRF blue imports from red.

r1 has no Ethernet segment in these cases.
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.bgp_restart_peers import sessions_back, sessions_before
from lib.mgmt_edit import edit_ok, vrf_xpath
from leaf_lib import (
    C1,
    DEFER,
    FAMILIES,
    PREFIX,
    Stream,
    begin,
    fabric_is_whole,
    kernel_route,
    kill,
    neighbor_away,
    poll,
    restarting,
    start,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

# from the start of bgpd until every wait has ended
SECONDS = DEFER + 20
LATE = 10
CASES = [
    ("fabric", "at_once"),
    ("fabric", "customer_late"),
    ("fabric", "one_away"),
    ("leak", "at_once"),
    ("leak", "customer_late"),
]


@pytest.fixture(scope="module")
def tgen(request):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(request.module.__name__)
    yield tgen
    tgen.stop_topology()


WAYS = {"fabric": ("h3", "r3", "red"), "leak": ("hb", "r1", "blue")}


def customer(tgen, there):
    "c1 has its sessions to r1, or shuts them."
    state = "enable" if there else "disable"
    peers = [
        {"address": address, "admin-state": state}
        for address in ("10.11.0.1", "fd00:11::1")
    ]
    edit_ok(
        tgen.gears["c1"],
        "merge",
        vrf_xpath("default"),
        {"frr-vrf:vrf": [{"name": "default", "frr-bgp:bgp": {"neighbor": peers}}]},
    )


@pytest.mark.parametrize("way, order", CASES)
def test_bgpd_restart(tgen, way, order):
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    host, leaf, vrf = WAYS[way]
    fabric_is_whole(tgen, segment=False)
    neighbor_away(r1, "red", order == "one_away")
    before = sessions_before([(r3, "10.0.0.1")])
    streams = {
        family: Stream(tgen.gears[host], C1[family], SECONDS) for family in FAMILIES
    }
    began = time.monotonic()
    kill(r1, "bgpd")
    late = order != "at_once"
    if late:
        customer(tgen, False)
    begin(r1, "bgpd")
    back = sessions_back([(r3, "10.0.0.1")], before)
    up = None

    without = {family: [] for family in FAMILIES}
    while time.monotonic() < began + SECONDS:
        if late and up is None and back() is None:
            up = time.monotonic()
        if late and up and time.monotonic() > up + LATE:
            customer(tgen, True)
            late = False
        for family in FAMILIES:
            now = time.monotonic() - began
            if not kernel_route(tgen.gears[leaf], vrf, PREFIX[family]):
                without[family].append(round(now, 1))
        topotest.sleep(0.5)

    assert not late, "r3: no new session to r1"
    for vrf_name, router, address in (
        ("default", "r3", "10.0.0.3"),
        ("red", "c1", "10.11.0.2"),
        ("red", "c1", "fd00:11::2"),
    ):
        poll(
            lambda: restarting(r1, vrf_name, address),
            False,
            "r1: whether %s says that it restarts" % router,
        )
    found = {}
    for family in FAMILIES:
        lost, sent = streams[family].lost()
        gone = without[family]
        found[family] = {
            "lost": "%d of %d" % (lost, sent) if lost else 0,
            "without the route": "%s s to %s s" % (gone[0], gone[-1]) if gone else 0,
        }
    assert found == {
        family: {"lost": 0, "without the route": 0} for family in FAMILIES
    }, "%s over the restart of r1's bgpd, the route in the kernel of %s" % (host, leaf)
