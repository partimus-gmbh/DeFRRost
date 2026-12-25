#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A tenant loses its L3VNI while a graceful restart of bgpd waits for EVPN.

r1 has the tenant GREEN with the L3VNI 4002 and one neighbor in it, r2's
instance of GREEN, which knows of no L3VNI: GREEN imports nothing. r1's bgpd
restarts and GREEN's own wait ends with its neighbor's End-of-RIB, but its
tables wait for the End-of-RIB of the EVPN neighbor too, which r2 holds back.

GREEN loses its L3VNI and has nothing that is deferred. Then the EVPN neighbor
sends End-of-RIB, and zebra has to hear soon that GREEN's tables are
complete: until then it keeps what GREEN had before the restart.
"""

import os
import sys

import pytest
from lib.mgmt_edit import edit_ok, VRF_LIST
from lib.topotest import expect_within

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
from gr_complete_lib import (
    add_bridge_vni,
    DEFAULT_BGP,
    expect,
    Log,
    neighbor,
    paths_of,
    r1_mode,
    r2_end_of_rib,
    session_up,
    session_without_r_bit,
    Size,
    start,
    start_bgpd,
    told,
    topology,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

SIZE = Size(macs=3, nets=0)
# the selection deferral of r1: the timer is not what ends the waits here
LONG = 300
GREEN = "/frr-vrf:vrf[name='GREEN']"
GREEN_BGP = GREEN + "/frr-bgp:bgp"
GREEN_L3VNI = 4002
CE = "192.168.2.2"
NET = "10.40.9.0/24"
NET_ENTRY = GREEN_BGP + "/address-family/ipv4-unicast/network[prefix='%s']" % NET
# zebra hears of the end of the wait at once, not by a timer
SOON = 10


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = topology(request.module.__name__, SIZE)
    for number, name in enumerate(("r1", "r2"), 1):
        router = tgen.gears[name]
        router.cmd_raises("ip link add GREEN type vrf table 11")
        router.cmd_raises("ip link set GREEN up")
        router.cmd_raises("ip link set %s-eth1 master GREEN" % name)
        router.cmd_raises("ip addr add 192.168.2.%d/24 dev %s-eth1" % (number, name))
        router.cmd_raises("ip link set %s-eth1 up" % name)
    add_bridge_vni(tgen.gears["r1"], GREEN_L3VNI, vrf="GREEN")
    yield tgen
    tgen.stop_topology()


def l3vni(r1, on):
    "r1's GREEN has its L3VNI, or not."
    if not on:
        edit_ok(r1, "remove", GREEN + "/frr-services:l3vpn/domain[name='dc']")
        return
    domain = [{"name": "dc", "evpn": {"l3vni": GREEN_L3VNI}}]
    entry = {"name": "GREEN", "frr-services:l3vpn": {"domain": domain}}
    edit_ok(r1, "merge", GREEN, {VRF_LIST: [entry]})


def network(r2, on):
    "r2 announces NET in GREEN, or not."
    if not on:
        edit_ok(r2, "remove", NET_ENTRY)
        return
    family = {"ipv4-unicast": {"network": [{"prefix": NET}]}}
    edit_ok(r2, "merge", GREEN_BGP, {"frr-bgp:bgp": {"address-family": family}})


def green_entry(number):
    "The vrf entry of GREEN at the router with the number: one session."
    family = {"ipv4-unicast": {"admin-state": "enable"}}
    graceful = {"restart-time": 2} if number == 2 else {"select-defer-time": LONG}
    bgp = {
        "router-id": "10.0.0.%d" % number,
        "graceful-restart": graceful,
        "neighbor-defaults": {
            "timers": {"keepalive": 3, "holdtime": 30, "connect-retry": 1},
            "address-family": family,
        },
        "neighbor": [{"address": "192.168.2.%d" % (3 - number), "remote-as": 65000}],
    }
    blackhole = {"prefix": NET, "blackhole": {}}
    entry = {"name": "GREEN", "type": "tenant", "frr-bgp:bgp": bgp}
    if number == 2:
        entry["frr-static:static-routes"] = {"route": [blackhole]}
    return entry


def ce_ended(r1):
    "A check: r1's GREEN waits for its neighbor and has its End-of-RIB."

    def check():
        out = neighbor(r1, CE, vrf="GREEN")
        if out.get("bgpState") != "Established":
            return "GREEN: %s" % out.get("bgpState")
        if out.get("neighborCapabilities", {}).get("rBitReceived"):
            return "GREEN: the neighbor's OPEN carries the Restart State bit"
        got = out.get("gracefulRestartInfo", {}).get("endOfRibRecv", {})
        return None if got.get("ipv4Unicast") else "GREEN: no End-of-RIB: %s" % got

    return check


def test_start(tgen):
    "r1 is a restarter that waits for a long time, GREEN has its session."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    start(tgen, SIZE)
    for number, router in ((1, r1), (2, r2)):
        edit_ok(router, "merge", GREEN, {VRF_LIST: [green_entry(number)]})
    l3vni(r1, True)
    # r2's OPEN says that it restarted itself while its startup window runs:
    # it runs for the restart time once the instance comes up again
    log = Log(r2, "bgpd")
    edit_ok(r2, "merge", GREEN_BGP, {"frr-bgp:bgp": {"admin-state": "disable"}})
    edit_ok(r2, "remove", GREEN_BGP + "/admin-state")
    expect(log.has("VRF GREEN: Startup timer expired"), "r2's startup in GREEN")
    gr = {"graceful-restart": {"select-defer-time": LONG}}
    edit_ok(r1, "merge", DEFAULT_BGP, {"frr-bgp:bgp": gr})
    r1_mode(r1, "instances")
    expect(session_without_r_bit(r1), "the session as a restarter", count=60)
    expect(ce_ended(r1), "GREEN's session", count=60)


# GREEN advertises only what zebra has installed (fib) and had a route in the
# wait (route), or neither
@pytest.mark.parametrize("fib, route", [(True, True), (False, False)])
def test_l3vni_goes_in_the_wait(tgen, fib, route):
    "The end of the EVPN wait completes the tables of GREEN."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    edit_ok(
        r1, "merge", GREEN_BGP, {"frr-bgp:bgp": {"advertise-after-fib-install": fib}}
    )
    network(r2, True)
    expect(lambda: None if paths_of(r1, NET, "GREEN") else "none", "r2's route")
    if not route:
        network(r2, False)
        expect(lambda: paths_of(r1, NET, "GREEN") or None, "r2's route goes")
    r2_end_of_rib(r2, False)
    try:
        r1.net.killRouterDaemons(["bgpd"])
        expect(session_up(tgen, False), "the session stays with bgpd stopped")
        log = Log(r1, "zebra")
        start_bgpd(r1)
        expect(session_without_r_bit(r1), "r1 is to wait for r2", count=90)
        expect(told(log, "GREEN", "pending", "ipv4"), "GREEN waits", count=10)
        expect(ce_ended(r1), "GREEN's own wait", count=60)
        if route:
            deferred = paths_of(r1, NET, "GREEN")
            assert deferred and deferred[0].get("selectDefered"), deferred
            network(r2, False)
            expect(lambda: paths_of(r1, NET, "GREEN") or None, "r2's route goes")
        l3vni(r1, False)
        # the neighbor has no IPv6 routes, but that table waits for EVPN as well
        complete = told(log, "GREEN", "complete", "ipv4", "ipv6")
        ended = told(log, "default", "complete", "l2vpn")
        assert ended() is not None, "the EVPN wait is over before"
        r2_end_of_rib(r2, True)
        expect(ended, "the End-of-RIB of the EVPN neighbor", count=30)
        expect_within(complete, None, SOON, "zebra hears that GREEN is complete")
    finally:
        r2_end_of_rib(r2, True)
        network(r2, False)
        l3vni(r1, True)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
