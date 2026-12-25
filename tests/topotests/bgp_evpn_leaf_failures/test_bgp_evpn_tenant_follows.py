#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A leaf's bgpd is away for a while, and the tenant has no word of its own about
graceful restart.

The routes that red has from EVPN came by the sessions of the default VRF. So red
follows that one: they stay, and hosts use them, while graceful restart is in
effect there, by its mode or at its neighbors. A mode of red itself ends that,
whatever it says. A VRF that is no tenant of EVPN goes by itself alone.

r3 has no neighbor in red. It reaches h1 by the host route of its MAC/IP route
and c1 by a type 5 route, both of r1. In one case red has a neighbor, which never
comes and does without graceful restart: nobody waits for it.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok, edits_ok, vrf_xpath
from leaf_lib import (
    C1,
    FAMILIES,
    H1,
    HV,
    PREFIX,
    Stream,
    begin,
    customer,
    fabric_is_whole,
    host_vteps,
    kernel_route,
    kill,
    poll,
    show,
    start,
    startup_ends,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

GR = "/frr-bgp:bgp/graceful-restart"
DEFAULT, RED = vrf_xpath("default"), vrf_xpath("red")
LEAVES = ("10.0.0.1", "10.0.0.2")
# r3's own network in red, a type 5 route at r1
H3_PREFIX = {"ipv4": "10.3.0.0/24", "ipv6": "fd00:3::/64"}
# red's neighbor that never comes
NOBODY = "10.3.0.200"
# how long bgpd is away with the hosts sending, and echo requests that may be
# lost to the load of the runner
SECONDS = 8
LOST = 3
# the default VRF: its mode, that of its neighbors. red: its mode, a neighbor.
# Then by whose word the routes stay
CASES = {
    "mode": ("restarter", None, None, False, "evpnInstance"),
    "neighbors": (None, "restarter", None, False, "evpnInstance"),
    "mode-with-neighbor": ("restarter", None, None, True, "evpnInstance"),
    "mode-both": ("restarter", None, "restarter", False, "instance"),
    "none": (None, None, None, False, "none"),
    "tenant-disables": ("restarter", None, "disable", False, "none"),
    "tenant-helps": (None, "restarter", "helper", False, "none"),
}


@pytest.fixture(scope="module")
def tgen(request):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(request.module.__name__)
    r1 = tgen.gears["r1"]
    # its restart-time is the default of two minutes, short for this window only
    edit_ok(
        r1, "merge", DEFAULT + GR, {"frr-bgp:graceful-restart": {"restart-time": 5}}
    )
    startup_ends(r1)
    edit_ok(r1, "remove", DEFAULT + GR + "/restart-time", None)
    yield tgen
    tgen.stop_topology()


def mode(path, value):
    "The edit that writes the mode of graceful restart below path, or removes it."
    if value is None:
        return ("remove", path + "/mode", None)
    return ("merge", path, {"frr-bgp:graceful-restart": {"mode": value}})


def settings(r3, evpn, neighbors, tenant, neighbor):
    "Graceful restart at r3, and a neighbor of red or none."
    entry = {"address": NOBODY, "remote-as": 65009}
    # r1 and r2 keep r3's routes as long as r3's bgpd is away
    stays = {"restart-time": 60, "preserve-forwarding-state": True}
    edits = [
        ("merge", DEFAULT + GR, {"frr-bgp:graceful-restart": stays}),
        mode(DEFAULT + GR, evpn),
        mode(RED + GR, tenant),
    ]
    for address in LEAVES:
        path = "%s/frr-bgp:bgp/neighbor[address='%s']" % (DEFAULT, address)
        edits.append(mode(path + "/graceful-restart", neighbors))
    if neighbor:
        edits.append(
            ("merge", RED + "/frr-bgp:bgp", {"frr-bgp:bgp": {"neighbor": [entry]}})
        )
    else:
        path = "%s/frr-bgp:bgp/neighbor[address='%s']" % (RED, NOBODY)
        edits.append(("remove", path, None))
    edits_ok(r3, edits)


def retention(router, vrf):
    return show(router, "bgp vrfs")["vrfs"][vrf]["gracefulRestartRetention"]


def words_owed(router):
    "The tables of red whose end zebra has not heard of."
    vrf = show(router, "bgp vrfs").get("vrfs", {}).get("red")
    if not vrf:
        return ["red"]
    return [
        table["addressFamily"]
        for table in vrf["gracefulRestartTables"]
        if table.get("zebraWord", "none") != "none"
    ]


def routes_of_r1(r3):
    "The routes of red to h1 and c1 in r3's kernel."
    got = [address for address in H1.values() if host_vteps(r3, address)]
    return got + [p for p in PREFIX.values() if kernel_route(r3, "red", p)]


def h1_is_there(r1, there):
    "The leaf r1 knows h1, or lost it."
    r1.cmd_raises("ip link set r1-h1 %s" % ("up" if there else "down"))
    if not there:
        for family in FAMILIES:
            flag = "-6" if family == "ipv6" else "-4"
            r1.cmd_raises("ip %s neigh flush dev br100 %s" % (flag, H1[family]))


@pytest.mark.parametrize("case", CASES)
def test_routes_of_the_tenant(tgen, case):
    """bgpd of r3 stops. The routes of red stay and carry what h3 sends, or go.
    When bgpd comes back, those that r1 does not have any more go."""
    evpn, neighbors, tenant, neighbor, says = CASES[case]
    r1, r3, h3 = tgen.gears["r1"], tgen.gears["r3"], tgen.gears["h3"]
    everything = list(H1.values()) + list(PREFIX.values())

    settings(r3, evpn, neighbors, tenant, neighbor)
    fabric_is_whole(tgen, segment=False)
    poll(lambda: routes_of_r1(r3), everything, "r3 before the stop", count=90)
    said = retention(r3, "red")

    kill(r3, "bgpd")
    stopped = True
    try:
        if says == "none":
            poll(lambda: routes_of_r1(r3), [], "r3 without bgpd", count=20)
            assert said == says
            return
        streams = [
            Stream(h3, target[family], SECONDS)
            for target in (H1, C1)
            for family in FAMILIES
        ]
        lost = {stream.what: stream.lost() for stream in streams}
        assert routes_of_r1(r3) == everything, "r3 without bgpd"
        assert all(gone <= LOST for gone, _ in lost.values()), "lost: %s" % lost
        assert said == says
        customer(tgen, False)
        h1_is_there(r1, False)
        stopped = False
        begin(r3, "bgpd")
        poll(lambda: routes_of_r1(r3), [], "r3 with bgpd again", count=60)
        poll(lambda: words_owed(r3), [], "r3: what red still waits for", count=30)
        for family in FAMILIES:
            assert host_vteps(r3, HV[family]), "r3 lost a host of r2"
    finally:
        customer(tgen, True)
        h1_is_there(r1, True)
        if stopped:
            begin(r3, "bgpd")


def test_vrf_without_evpn(tgen):
    """blue of r1 has a route of red by a leak, but no L3VNI. Without a mode of
    their own red follows the default VRF and blue does not."""
    r1 = tgen.gears["r1"]
    fabric_is_whole(tgen, segment=False)
    edits_ok(
        r1, [("remove", vrf_xpath(vrf) + GR + "/mode", None) for vrf in ("red", "blue")]
    )
    try:
        fabric_is_whole(tgen, segment=False)
        for family in FAMILIES:
            route = (r1, "blue", PREFIX[family])
            poll(lambda: bool(kernel_route(*route)), True, "blue's route", count=60)
        assert retention(r1, "default") == "instance"
        assert retention(r1, "red") == "evpnInstance"
        assert retention(r1, "blue") == "none"
        kill(r1, "bgpd")
        try:
            for family in FAMILIES:
                route = (r1, "blue", PREFIX[family])
                poll(lambda: kernel_route(*route), [], "blue without bgpd", count=20)
                assert kernel_route(r1, "red", H3_PREFIX[family]), "red without bgpd"
        finally:
            begin(r1, "bgpd")
    finally:
        for vrf in ("red", "blue"):
            edit_ok(
                r1,
                "merge",
                vrf_xpath(vrf) + GR,
                {"frr-bgp:graceful-restart": {"mode": "restarter"}},
            )


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
