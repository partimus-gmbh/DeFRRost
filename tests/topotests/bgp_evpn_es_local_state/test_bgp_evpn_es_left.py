#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A leaf loses its link to an Ethernet segment: the hosts there stay reachable.

The leaves and ce of test_bgp_evpn_es_local_state. h1 has a bond with a port to
leaf1 and one to leaf2 and speaks through leaf2. leaf2's port goes down: leaf2
takes back its A-D per ES route at once. It withdraws the MAC/IP route of h1 or keeps
it for a while without the tenant's part, that depends on what leaf1 last said of
h1. (A VTEP that keeps the whole route: test_irb_import_group.py of
bgp_evpn_irb_edge.) leaf3, which routes from ce to h1, has to use leaf1 alone from
then on, whether its host routes go by the nexthop group of the segment or name the
leaves themselves (es-host-routes-use-nexthop-group unset, enable and disable).

What reaches h1 is counted at h1, the way back plays no part.
"""

import json
import os
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
import test_bgp_evpn_es_local_state as state
from lib import topotest
from lib.evpn_segment import add_segment_bridge
from lib.mgmt_edit import config_loads_ok
from lib.topogen import Topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

SETTING = "es-host-routes-use-nexthop-group"
# the addresses of ce that send, each is a flow of its own
SOURCES = ["10.10.200.%d" % n for n in range(11, 27)]
# while the port goes: requests of one source, and the seconds between two
STREAM, GAP = 250, 0.02


def bond_h1(h1):
    "h1's address on a bond that takes frames from both ports and sends on the first."
    for command in (
        "ip link add bond0 type bond mode active-backup miimon 100 all_slaves_active 1",
        "ip addr flush dev h1-eth0",
        "ip link set h1-eth0 down",
        "ip link set h1-eth1 down",
        "ip link set h1-eth0 master bond0",
        "ip link set h1-eth1 master bond0",
        "ip link set bond0 address %s" % state.H1_MAC,
        "ip link set bond0 type bond primary h1-eth0",
        "ip link set bond0 up",
        "ip addr add %s/24 dev bond0" % state.H1,
        "ip route replace default via %s" % state.GW["leaf2"],
        # an answer for each request, however many there are
        "sysctl -w net.ipv4.icmp_ratelimit=0",
    ):
        h1.cmd_raises(command)


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(state.build_topo, request.module.__name__)
    tgen.start_topology()
    for name in state.LEAVES:
        leaf = tgen.gears[name]
        leaf.cmd_raises("ip link add RED type vrf table 10")
        leaf.cmd_raises("ip link set RED up")
        state.add_vni(leaf, 4001)
        add_segment_bridge(leaf, 100, state.LO[name], "RED")
        leaf.cmd_raises("ip addr add %s/24 dev br100" % state.GW[name])
        if name == "leaf3":
            leaf.cmd_raises("ip link set leaf3-eth1 master RED")
        else:
            state.add_segment_port(leaf)
    bond_h1(tgen.gears["h1"])
    for name in state.LEAVES + ("ce",):
        tgen.gears[name].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    # behind the start, which clears the addresses of a router
    for source in SOURCES:
        tgen.gears["ce"].cmd_raises("ip addr add %s/24 dev ce-eth0" % source)
    yield tgen
    tgen.stop_topology()


def requests_at_h1(tgen):
    "The ICMP echo requests h1 has got."
    lines = tgen.gears["h1"].cmd_raises("grep ^Icmp: /proc/net/snmp").splitlines()
    names, values = lines[0].split(), lines[1].split()
    return int(values[names.index("InEchos")])


def requests(tgen, sources, count):
    "Each of the sources sends count requests to h1, without the way back ping says 1."
    return [
        tgen.gears["ce"].popen(
            ["ping", "-q", "-c", str(count), "-i", str(GAP), "-W", "1"]
            + ["-I", source, state.H1],
            stdout=subprocess.DEVNULL,
        )
        for source in sources
    ]


def lost(tgen):
    "How many of ten requests from each source do not reach h1."
    before = requests_at_h1(tgen)
    # all at once: h1 speaks to no leaf meanwhile, which do not know it for long then
    for stream in requests(tgen, SOURCES, 10):
        stream.wait(timeout=30)
    return 10 * len(SOURCES) - (requests_at_h1(tgen) - before)


def vteps(leaf3):
    "The active VTEPs of the segment at leaf3's bgpd."
    out = leaf3.vtysh_cmd(
        "show bgp l2vpn evpn es %s json" % state.ESI, isjson=True
    ).get("vteps", [])
    return sorted(v["vtep_ip"] for v in out if "active" in v.get("flags", []))


def vteps_are(leaf3, *leaves):
    def check():
        got = vteps(leaf3)
        want = sorted(state.LO[name] for name in leaves)
        return None if got == want else "leaf3 has the VTEPs %s" % got

    return check


def reported_by(leaf3, leaf):
    "leaf3's bgpd has the MAC/IP route of h1 from leaf."
    out = leaf3.vtysh_cmd("show bgp l2vpn evpn route type macip json", isjson=True)
    for routes in out.values():
        for prefix, route in routes.items() if isinstance(routes, dict) else ():
            if state.H1_MAC not in prefix or "[%s]" % state.H1 not in prefix:
                continue
            for path in state.flat(route.get("paths")):
                hops = [hop.get("ip") for hop in path.get("nexthops", [])]
                if state.LO[leaf] in hops:
                    return True
    return False


def goes_to(leaf3, *leaves):
    "A check: zebra's route of h1 in RED has exactly the leaves as next hops."

    def check():
        route = state.zebra_route(leaf3)
        if not route or not route.get("installed"):
            return "zebra has %s" % json.dumps(route)
        got = sorted(hop.get("ip") for hop in route.get("nexthops", []))
        want = sorted(state.LO[name] for name in leaves)
        return None if got == want else "h1 goes to %s" % got

    return check


def h1_behind_both(tgen):
    "Both leaves are on the segment and announce h1."
    leaf3 = tgen.gears["leaf3"]

    def check():
        tgen.gears["h1"].run("ping -c 1 -W 1 %s" % state.GW["leaf2"])
        for leaf in ("leaf1", "leaf2"):
            if not reported_by(leaf3, leaf):
                return "leaf3 has no route of h1 from %s" % leaf
        return vteps_are(leaf3, "leaf1", "leaf2")()

    state.expect(check, "h1 behind leaf1 and leaf2")


def test_the_configuration_loads(tgen):
    for name in state.LEAVES + ("ce",):
        config_loads_ok(tgen.gears[name])
    h1_behind_both(tgen)
    state.expect(state.ce_has(tgen.gears["ce"], state.H1 + "/32"), "h1's route at ce")


@pytest.mark.parametrize("use", (None, "enable", "disable"))
def test_a_leaf_leaves_the_segment(tgen, use):
    "leaf2's port goes down and comes back while ce sends to h1."
    leaf2, leaf3 = tgen.gears["leaf2"], tgen.gears["leaf3"]
    state.multihoming(leaf3, SETTING, use)
    h1_behind_both(tgen)
    state.expect(lambda: "lost %d" % n if (n := lost(tgen)) else None, "the start")

    before = requests_at_h1(tgen)
    streams = requests(tgen, SOURCES[:4], STREAM)
    leaf2.cmd_raises("ip link set leaf2-eth1 down")
    try:
        state.expect(vteps_are(leaf3, "leaf1"), "leaf2 has left the segment", count=20)
        state.expect(goes_to(leaf3, "leaf1"), "h1 behind leaf1 alone", count=5)
        for stream in streams:
            stream.wait(timeout=60)
        gone = STREAM * len(streams) - (requests_at_h1(tgen) - before)
        logger.info("%s %s: %d requests lost as leaf2 left", SETTING, use, gone)
        assert gone * GAP / len(streams) < 3, "%d requests lost" % gone
        behind = lost(tgen)
        assert behind == 0, "%d requests lost behind the change" % behind
    finally:
        leaf2.cmd_raises("ip link set leaf2-eth1 up")
    h1_behind_both(tgen)
    state.expect(goes_to(leaf3, "leaf1", "leaf2"), "h1 behind both leaves again")
    state.expect(lambda: "lost %d" % n if (n := lost(tgen)) else None, "the end")


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
