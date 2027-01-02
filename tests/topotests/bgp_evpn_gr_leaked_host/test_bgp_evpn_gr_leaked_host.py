#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A leaf withdraws a host of one tenant while bgpd of another leaf waits with
the selection behind its restart: the route that leaks from another tenant to
the same address by the same VTEP stays.

r1 is a leaf. r2 and r3 are two leaves with one VTEP address, as a pair of
switches has it. All have the tenants red (L3VNI 4001) and blue (L3VNI 4002).
blue of r1 imports red with evpn-route-next-hop direct: what it gets of red
goes to the VTEP by red's SVI.

  LEAKED  a host in bd100 of red on r3, so blue of r1 has red's route to it
  OWN     a host in bd200 of blue on r2

bgpd of r1 starts again and waits for r3, whose session stays shut: it knows
nothing of LEAKED. In the wait LEAKED comes up in bd200 of blue as well and goes
again, then OWN goes. zebra of r1 hears of both at once and in that order. What
it kept for blue goes to the VTEP in both cases, but only the route to OWN is
the one that r2 withdrew.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import config_loads_ok, edit_ok, vrf_xpath
from lib.topogen import Topogen
from bgp_evpn_leaf_failures.leaf_lib import (
    DEFER,
    begin,
    host_prefix,
    kernel,
    kill,
    poll,
    restarting,
    run_all,
    show,
    startup_ends,
    vtep_of,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

LEAKED = ("10.1.0.60", "fd00:1::60")
OWN = ("10.1.0.61", "fd00:1::61")
VTEP = {"r1": "10.255.0.1", "r2": "10.255.0.2", "r3": "10.255.0.2"}
# the VNIs of a leaf and their tenants
VNIS = {
    "r1": {4001: "red", 4002: "blue"},
    "r2": {4001: "red", 4002: "blue", 200: "blue"},
    "r3": {4001: "red", 4002: "blue", 100: "red"},
}
# by the VNI of the bridge domain
MAC = {100: "02:00:00:00:01:60", 200: "02:00:00:00:02:60"}


@pytest.fixture(scope="module")
def tgen(request):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen({"s1": tuple(VNIS)}, request.module.__name__)
    tgen.start_topology()
    for name, vnis in VNIS.items():
        leaf = tgen.gears[name]
        run_all(
            leaf,
            """
            sysctl -w net.ipv4.ip_forward=1
            sysctl -w net.ipv6.conf.all.forwarding=1
            ip link add red type vrf table 100
            ip link add blue type vrf table 200
            ip link set red up
            ip link set blue up
            """,
        )
        for vni, vrf in vnis.items():
            run_all(
                leaf,
                """
                ip link add br{0} type bridge
                ip link set br{0} master {1}
                ip link add vxlan{0} type vxlan id {0} dstport 4789 local {2} nolearning
                ip link set vxlan{0} master br{0} addrgenmode none
                bridge link set dev vxlan{0} learning off
                ip link set br{0} up
                ip link set vxlan{0} up
                """.format(
                    vni, vrf, VTEP[name]
                ),
            )
        for vni in set(vnis) & set(MAC):
            run_all(
                leaf,
                """
                ip link add hosts{0} type dummy
                ip link set hosts{0} master br{0}
                ip link set hosts{0} up
                ip addr add 10.1.0.1/24 dev br{0}
                ip -6 addr add fd00:1::1/64 dev br{0} nodad
                bridge fdb add {1} dev hosts{0} master static
                """.format(
                    vni, MAC[vni]
                ),
            )
        leaf.load_frr_config(
            os.path.join(CWD, name, "frr.conf"), extra_daemons=[("bgpd", "--model")]
        )
    tgen.start_router()
    for name in VNIS:
        config_loads_ok(tgen.gears[name])
    # r2 and r3 have not restarted themselves
    for name in ("r2", "r3"):
        startup_ends(tgen.gears[name])
    yield tgen
    tgen.stop_topology()


def host(leaf, vni, addresses, there):
    "The host of the bridge domain has the addresses, or has them no more."
    for address in addresses:
        leaf.cmd_raises(
            "ip neigh %s %s lladdr %s dev br%d nud permanent"
            % ("replace" if there else "del", address, MAC[vni], vni)
        )


def ways(r1, vrf, addresses):
    "The VTEP and the device by which the kernel of r1 sends to each address."
    found = []
    for address in addresses:
        flag = "-6" if ":" in address else "-4"
        rows = kernel(
            r1, "ip %s -j route show vrf %s %s" % (flag, vrf, host_prefix(address))
        )
        hops = [hop for row in rows for hop in row.get("nexthops", [row])]
        found.append([(vtep_of(hop.get("gateway")), hop.get("dev")) for hop in hops])
    return found


def by_red():
    return [[(VTEP["r2"], "br4001")]] * 2


def by_blue():
    return [[(VTEP["r2"], "br4002")]] * 2


def received(r1):
    """How many EVPN routes r1 has of r2. It counts a withdrawn one no more at once,
    the path itself is shown until the selection runs."""
    peers = show(r1, "bgp l2vpn evpn summary").get("peers", {})
    return peers.get("10.0.0.2", {}).get("pfxRcd")


def evpn_waits(r1):
    vrfs = show(r1, "bgp vrfs").get("vrfs", {})
    return [
        table["addressFamily"]
        for table in vrfs.get("default", {}).get("gracefulRestartTables", [])
        if table.get("zebraWord", "none") != "none" or table["neighborWord"] != "none"
    ]


def end_of_rib_came(r1):
    entry = show(r1, "bgp neighbors 10.0.0.2").get("10.0.0.2", {})
    received = entry.get("gracefulRestartInfo", {}).get("endOfRibRecv", {})
    return received.get("l2VpnEvpn", False)


def session_to_r1(r3, state):
    entry = {"address": "10.0.0.1", "admin-state": state}
    tree = {"name": "default", "frr-bgp:bgp": {"neighbor": [entry]}}
    edit_ok(r3, "merge", vrf_xpath("default"), {"frr-vrf:vrf": [tree]})


def test_the_leaked_route_stays(tgen):
    r1, r2, r3 = (tgen.gears[name] for name in VNIS)
    host(r3, 100, LEAKED, True)
    host(r2, 200, OWN, True)
    poll(lambda: ways(r1, "red", LEAKED), by_red(), "r1: LEAKED in red")
    poll(lambda: ways(r1, "blue", LEAKED), by_red(), "r1: LEAKED in blue")
    poll(lambda: ways(r1, "blue", OWN), by_blue(), "r1: OWN in blue")
    # the waits of the start are over
    poll(lambda: evpn_waits(r1), [], "r1: the tables that wait", count=DEFER + 120)

    kill(r1, "bgpd")
    session_to_r1(r3, "disable")
    begin(r1, "bgpd")
    poll(
        lambda: restarting(r1, "default", "10.0.0.2"),
        False,
        "r1: whether r2 says that it restarts",
    )
    poll(lambda: end_of_rib_came(r1), True, "r1: whether the End-of-RIB of r2 came")
    routes = received(r1)
    host(r2, 200, LEAKED, True)
    poll(lambda: received(r1), routes + 2, "r1: the routes of r2 with LEAKED in blue")
    host(r2, 200, LEAKED, False)
    poll(lambda: received(r1), routes, "r1: the routes of r2 without LEAKED in blue")
    host(r2, 200, OWN, False)
    poll(lambda: ways(r1, "blue", OWN), [[], []], "r1: OWN in blue")
    found = ways(r1, "blue", LEAKED)
    assert "l2VpnEvpn" in evpn_waits(r1), "r1: the tables that wait"
    assert found == by_red(), "r1: LEAKED in blue, r2 withdrew the one of blue"

    session_to_r1(r3, "enable")
    poll(lambda: evpn_waits(r1), [], "r1: the tables that wait", count=DEFER + 20)
    for vrf in ("red", "blue"):
        poll(lambda: ways(r1, vrf, LEAKED), by_red(), "r1: LEAKED in %s" % vrf)
    assert ways(r1, "blue", OWN) == [[], []], "r1: OWN in blue behind the wait"


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
