#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What bgpd takes for a connected prefix after the address of that prefix went.

    r1 ----+---- r2     10.0.1.0/24, r1's port and the device leaf0 are in a VRF
           |
           +---- r3     announces 203.0.113.0/24 with the next hop 10.0.1.200

Everyone is on one link, so r1 gives r2 the route with the next hop that r3 set:
r2 reaches it itself. With 10.0.1.193/26 on leaf0 the next hop is on that link of
r1's, which r2 is not on, and r1 names itself. When the address goes the next hop
is r3's again.

Meanwhile the address was told to bgpd more than once: the kernel sends one more
message on the link, zebra starts again, leaf0 moves into the VRF, or the VRF gets
another name.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen

pytestmark = [pytest.mark.mgmtd]

PREFIX = "203.0.113.0/24"
OTHER, OURS = "10.0.1.200", "10.0.1.1"
LEAF = "10.0.1.193/26"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    def build(tgen):
        switch = tgen.add_switch("s1")
        for name in ("r1", "r2", "r3"):
            switch.add_link(tgen.add_router(name))

    topology = Topogen(build, request.module.__name__)
    topology.start_topology()
    r1 = topology.gears["r1"]
    r1.cmd_raises("ip link add red type vrf table 11")
    r1.cmd_raises("ip link set red up")
    r1.cmd_raises("ip link set r1-eth0 master red")
    for router in topology.routers().values():
        router.load_frr_config(
            os.path.join(CWD, "%s/frr.conf" % router.name),
            daemons=["zebra", "mgmtd", ("bgpd", "--model")],
        )
    topology.start_router()
    yield topology
    topology.stop_topology()


@pytest.fixture
def leaf(tgen):
    "leaf0 without an address in the VRF red, which has the route."
    r1 = tgen.gears["r1"]
    check_next_hop(tgen, OTHER)
    r1.cmd_raises("ip link add leaf0 type dummy")
    r1.cmd_raises("ip link set leaf0 master red up")
    yield r1
    r1.cmd("ip link del leaf0")
    r1.cmd("ip link set blue name red")
    # what one case leaves in bgpd is not the next one's
    r1.killDaemons(["bgpd"])
    r1.startDaemons(["bgpd"])


def check_next_hop(tgen, wanted, vrf="red"):
    "r2 gets the route with the next hop wanted."

    def differs():
        # what is a third-party next hop is asked when a route is sent
        tgen.gears["r1"].vtysh_cmd("clear bgp vrf %s * soft out" % vrf)
        out = tgen.gears["r2"].vtysh_cmd(
            "show bgp ipv4 unicast %s json" % PREFIX, isjson=True
        )
        hops = [hop["ip"] for path in out.get("paths", []) for hop in path["nexthops"]]
        return None if hops == [wanted] else hops

    _, result = topotest.run_and_expect(differs, None, count=60, wait=1)
    assert result is None, "next hop %s, not %s" % (result, wanted)


def link_message(r1):
    "The kernel says something of leaf0, which stays up."
    r1.cmd_raises("ip link set leaf0 mtu 1400")


def zebra_again(r1):
    """A new zebra names bgpd what it has already. An address that goes before that is
    not known to it, and nobody takes it back from bgpd."""

    def both_sessions():
        clients = r1.vtysh_cmd("show zebra client json", isjson=True)
        return len(clients.get("bgp", []))

    r1.killDaemons(["zebra"])
    r1.startDaemons(["zebra"])
    topotest.expect_within(both_sessions, 2, 30, "bgpd is at the new zebra")


def nothing(_):
    "Nothing between the address and its end."


def address_goes(r1):
    r1.cmd_raises("ip addr del %s dev leaf0" % LEAF)


def device_goes(r1):
    "The address goes with its device."
    r1.cmd_raises("ip link del leaf0")


@pytest.mark.parametrize("goes", [address_goes, device_goes])
@pytest.mark.parametrize("meanwhile", [nothing, link_message, zebra_again])
def test_address_goes(tgen, leaf, meanwhile, goes):
    leaf.cmd_raises("ip addr add %s dev leaf0" % LEAF)
    check_next_hop(tgen, OURS)
    meanwhile(leaf)
    check_next_hop(tgen, OURS)
    goes(leaf)
    check_next_hop(tgen, OTHER)


def test_device_moved(tgen, leaf):
    "leaf0 has the address and is up when it moves into the VRF."
    leaf.cmd_raises("ip link set leaf0 nomaster")
    leaf.cmd_raises("ip addr add %s dev leaf0" % LEAF)
    leaf.cmd_raises("ip link set leaf0 master red")
    check_next_hop(tgen, OURS)
    address_goes(leaf)
    check_next_hop(tgen, OTHER)


def test_vrf_renamed(tgen, leaf):
    "The VRF of leaf0 is another one, and red again."
    leaf.cmd_raises("ip addr add %s dev leaf0" % LEAF)
    check_next_hop(tgen, OURS)
    leaf.cmd_raises("ip link set red name blue")
    check_next_hop(tgen, OURS, "blue")
    address_goes(leaf)
    check_next_hop(tgen, OTHER, "blue")
    leaf.cmd_raises("ip link set blue name red")
    check_next_hop(tgen, OTHER)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
