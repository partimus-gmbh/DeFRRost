#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The timer of a graceful restart ends the wait of bgpd, whatever else happens.

r1 restarts bgpd as a graceful restarter, r2 is its only neighbor (IPv4
unicast and L2VPN EVPN in vrf default). Both have the tenant RED with an
L3VNI and the bridge domain bd200. A route of RED that r1 imports from EVPN
while its L2VPN EVPN table waits is selected when that wait has ended.

A quick r2 sends its only End-of-RIB before the load of r1's configuration
has ended. That ends the wait, and the end of the load opens no other one: no
End-of-RIB would come to end it.

An r2 that is away sends none in the wait that the end of the load opens. The
timer (select-defer-time) ends it. A host of r1 goes in the wait, so r1
withdraws a route of its own: the timer ends the wait all the same.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

ADDRESS = {"r1": "192.168.1.1", "r2": "192.168.1.2"}
L3VNI = 4001
VNI = 200
HOST = "00:aa:00:00:00:01"
DEFAULT_BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
RED_BGP = "/frr-vrf:vrf[name='RED']/frr-bgp:bgp"
KEPT = "10.30.9.0/24"
# select-defer-time of r1, and what the selection of a tenant takes after it
DEFER = 15
SELECTION = 15
EVPN = "L2VPN EVPN"
LOADED = "All peers in VRF default are ADMIN down"
OPENS = "VRF default: Started path-select deferral timer for %s" % EVPN
ENDS = "VRF default afi: 3 safi: 5 Command ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE"
END_OF_RIB = "rcvd End-of-RIB for %s from %s in vrf default" % (EVPN, ADDRESS["r2"])


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    for name in ADDRESS:
        switch.add_link(tgen.add_router(name))


def add_bridge(router, vni, vrf=None):
    "The bridge br<vni> with the VXLAN device of vni."
    router.cmd_raises("ip link add br%d type bridge" % vni)
    if vrf:
        router.cmd_raises("ip link set br%d master %s" % (vni, vrf))
    router.cmd_raises("ip link set br%d up" % vni)
    router.cmd_raises(
        "ip link add vxlan%d type vxlan id %d dstport 4789 local 10.0.0.%s nolearning"
        % (vni, vni, router.name[1])
    )
    router.cmd_raises("ip link set vxlan%d master br%d addrgenmode none" % (vni, vni))
    router.cmd_raises("ip link set vxlan%d up" % vni)


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    for name in ADDRESS:
        router = tgen.gears[name]
        router.cmd_raises("ip link add RED type vrf table 10")
        router.cmd_raises("ip link set RED up")
        add_bridge(router, VNI)
        add_bridge(router, L3VNI, vrf="RED")
        router.cmd_raises("ip link add hosts type dummy")
        router.cmd_raises("ip link set hosts master br%d" % VNI)
        router.cmd_raises("ip link set hosts up")
        router.load_frr_config(
            os.path.join(CWD, "%s/frr.conf" % name),
            extra_daemons=[("bgpd", "--model")],
        )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def expect(func, what, desc, count=60):
    _, result = topotest.run_and_expect(func, what, count=count, wait=1)
    assert result == what, "%s: %s" % (desc, result)


class Log:
    "What bgpd of a router logs from now on."

    def __init__(self, router):
        self.path = os.path.join(router.gearlogdir, "bgpd.log")
        self.start = os.path.getsize(self.path)

    def find(self, line, behind=0):
        "Where the line is behind that place, None without it."
        with open(self.path, errors="replace") as f:
            f.seek(self.start)
            at = f.read().find(line, behind)
        return at if at >= 0 else None

    def has(self, line, behind=0):
        return self.find(line, behind) is not None


def neighbor(router, other):
    out = router.vtysh_cmd("show bgp neighbors %s json" % ADDRESS[other], isjson=True)
    return out.get(ADDRESS[other], {})


def session(router, other):
    "Whether the session is Established."
    return neighbor(router, other).get("bgpState") == "Established"


def kernel_has(router, prefix):
    "Whether the kernel of router has prefix of a BGP route in RED."
    out = router.cmd_raises("ip -j route show vrf RED %s" % prefix)
    return '"protocol":"bgp"' in out.replace(" ", "")


def has_own_host(router):
    "Whether bgpd of router has the route of its host as the best path."
    out = router.vtysh_cmd("show bgp l2vpn evpn route type 2 json", isjson=True)
    for table in out.values():
        if not isinstance(table, dict):
            continue
        for name, route in table.items():
            if HOST in name and isinstance(route, dict):
                paths = [p for group in route.get("paths", []) for p in group]
                if any(path.get("bestpath") for path in paths):
                    return True
    return False


def host(router, op):
    router.cmd_raises("bridge fdb %s %s dev hosts master static" % (op, HOST))


def add_network(r2, network):
    "The instance RED of r2 originates network."
    networks = {"ipv4-unicast": {"network": [{"prefix": network}]}}
    edit_ok(r2, "merge", RED_BGP, {"frr-bgp:bgp": {"address-family": networks}})


def link(r2, state):
    r2.cmd_raises("ip link set r2-eth0 %s" % state)


def stop_bgpd(tgen):
    "bgpd of r1 stops, with its host known. Returns its log from then on."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    host(r1, "replace")
    expect(lambda: has_own_host(r1), True, "r1 has its host")
    r1.net.killRouterDaemons(["bgpd"])
    expect(lambda: session(r2, "r1"), False, "r2: the session without bgpd of r1")
    return Log(r1)


def start_bgpd(r1, options="", load=True):
    old = r1.net.daemons_options.get("bgpd", "")
    r1.net.daemons_options["bgpd"] = ("%s %s" % (old, options)).strip()
    try:
        error = r1.net.startRouterDaemons(["bgpd"], replay_config=load)
        assert not error, "starting bgpd: %s" % error
    finally:
        r1.net.daemons_options["bgpd"] = old


def host_goes(r1):
    expect(lambda: has_own_host(r1), True, "r1 has its host")
    host(r1, "del")
    expect(lambda: has_own_host(r1), False, "r1 withdraws its host")


def in_the_wait(r1, log, goes):
    "The wait is open and a host of r1 goes, or nothing happens."
    expect(lambda: log.has(OPENS), True, "the end of the load opens the wait")
    if goes:
        host_goes(r1)
    assert not log.has(ENDS, log.find(OPENS)), "the wait ended before the timer"
    assert not log.has(END_OF_RIB, log.find(OPENS)), "an End-of-RIB in the wait"


def test_start(tgen):
    """r1 has the network of r2, and the start of r2 has ended: it does not
    tell that it restarts when r1 comes back."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    log = Log(r2)
    edit_ok(r2, "remove", DEFAULT_BGP + "/admin-state")
    ended = "VRF default: Startup timer expired"
    expect(lambda: log.has(ended), True, "r2: the end of its start")
    expect(lambda: session(r1, "r2"), True, "r1: the session", count=90)
    expect(lambda: kernel_has(r1, KEPT), True, "r1: %s" % KEPT, count=90)


@pytest.mark.parametrize("goes", [False, True], ids=["nothing", "host"])
def test_quick_neighbor(tgen, goes):
    """r2's End-of-RIB is there before the load has ended. r1 has a new network
    of its tenant without another wait."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    network = "10.30.%d.0/24" % (11 + goes)
    log = stop_bgpd(tgen)
    # the load is held back until the End-of-RIB is there
    start_bgpd(r1, load=False)
    expect(lambda: log.has(END_OF_RIB), True, "r2's End-of-RIB")
    caps = neighbor(r1, "r2").get("neighborCapabilities", {})
    assert not caps.get("rBitReceived"), "r2 told that it restarts: %s" % caps
    path = os.path.join(r1.gearlogdir, "debugs.conf")
    with open(path, "w") as f:
        f.write("debug bgp graceful-restart\n")
    r1.cmd_raises("vtysh -f %s" % path)
    expect(lambda: log.has(LOADED), True, "the end of the load")
    if goes:
        host_goes(r1)
    add_network(r2, network)
    topotest.expect_within(
        lambda: kernel_has(r1, network),
        True,
        SELECTION,
        desc="r1 has %s of the tenant" % network,
    )
    assert not log.has(OPENS), "the end of the load opened another wait"


@pytest.mark.parametrize("goes", [False, True], ids=["nothing", "host"])
@pytest.mark.parametrize("options", ["", "-K"], ids=["plain", "restart-flag"])
def test_neighbor_away(tgen, options, goes):
    "r2 does not come back. After the timer r1 tells zebra the end of the wait."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    log = stop_bgpd(tgen)
    link(r2, "down")
    try:
        start_bgpd(r1, options)
        in_the_wait(r1, log, goes)
        topotest.expect_within(
            lambda: log.has(ENDS, log.find(OPENS)),
            True,
            DEFER + SELECTION,
            desc="r1 tells zebra the end of the wait after the timer",
        )
    finally:
        link(r2, "up")
        expect(lambda: session(r1, "r2"), True, "r1: the session", count=90)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
