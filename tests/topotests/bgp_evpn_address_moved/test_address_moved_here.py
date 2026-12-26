#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
An address that has moved to this VTEP, while the leaf it left has not
withdrawn its MAC/IP route. The own host has the address then, and no route
of the tenant leads to the other leaf (RFC 9135 section 7.1).

        h1        ce
         | s3      | s2
         +-- r1 ---+
              | s1
            leaves   (../bgp_evpn_prefix_gateway/route_speaker.py)

r1 is a VTEP of AS 65000 with the tenant vrf-blue (L3VNI 2234) and its bridge
domain bd100 (VNI 100, br100 with 10.30.0.1/24 and 2001:db8:30::1/64). vrf-red
imports the routes of vrf-blue. ce (AS 65010) is a neighbor of vrf-blue. h1 is a
host of bd100: each test gives it a MAC and addresses of its own, which the
leaf a has announced before.
"""

import os
import platform
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

from address_moved_common import (
    Address,
    FAMILIES,
    l3_devices,
    leaves_start,
    leaves_stop,
    neighbor_paths,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

SUBNETS = {"ipv4": "10.30.0.%d/32", "ipv6": "2001:db8:30::%x/128"}
GATEWAY = {"ipv4": "10.30.0.1", "ipv6": "2001:db8:30::1"}


def build_topo(tgen):
    "Build function"
    for name in ("r1", "ce"):
        tgen.add_router(name)
    tgen.add_host("leaves", "10.0.0.100/24", "via 10.0.0.1")
    tgen.add_host("h1", "10.30.0.250/24", "via 10.30.0.1")
    for number, names in enumerate((("r1", "leaves"), ("r1", "ce"), ("r1", "h1")), 1):
        switch = tgen.add_switch("s%d" % number)
        for name in names:
            switch.add_link(tgen.gears[name])


def setup_module(mod):
    "Sets up the pytest environment"
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    if topotest.version_cmp(platform.release(), "4.18") < 0:
        pytest.skip("EVPN needs kernel 4.18")

    r1 = tgen.gears["r1"]
    l3_devices(r1)
    r1.cmd_raises(
        """
ip link set dev r1-eth1 master vrf-blue
ip link add br100 address 52:54:00:00:01:64 type bridge stp_state 0
ip link set dev br100 master vrf-blue
ip link add vxlan100 type vxlan id 100 dstport 4789 local 10.100.0.1 nolearning
ip link set dev vxlan100 master br100
ip link set dev r1-eth2 master br100
ip link set dev br100 up
ip link set dev vxlan100 up
ip addr add 10.30.0.1/24 dev br100
ip -6 addr add 2001:db8:30::1/64 dev br100 nodad
"""
    )
    topotest.neigh_gc_stale_time(r1, devs=["br100"])
    topotest.neigh_reachable_time(r1, devs=["br100"])
    r1.load_frr_config(
        os.path.join(CWD, "here/r1/frr.conf"), extra_daemons=[("bgpd", "--model")]
    )
    tgen.gears["ce"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()

    leaves_start(tgen)


def teardown_module(_mod):
    "Teardown the pytest environment"
    leaves_stop()
    get_topogen().stop_topology()


class Host:
    "h1 with a MAC and addresses of one test."

    def __init__(self, last):
        self.address = Address(last, SUBNETS)
        self.mac = "02:00:00:00:30:%02x" % last
        self.h1 = get_topogen().gears["h1"]
        self.h1.cmd_raises("ip addr flush dev h1-eth0")
        self.h1.cmd_raises("ip link set dev h1-eth0 address " + self.mac)

    def announce(self, leaf, number, **more):
        "leaf has the host, with this number of MAC Mobility."
        self.address.announce(leaf, number, mac=self.mac, **more)

    def comes(self):
        "The host is at r1 and speaks."
        for family in FAMILIES:
            net = self.address.net(family).split("/", maxsplit=1)[0]
            length = "24" if family == "ipv4" else "64 nodad"
            self.h1.cmd_raises("ip addr add %s/%s dev h1-eth0" % (net, length))
        for family in FAMILIES:
            topotest.expect_within(
                lambda: ", 0% packet loss"
                in self.h1.run("ping -c 1 -w 1 %s" % GATEWAY[family]),
                True,
                10,
                "h1 pings its gateway, " + family,
            )

    def goes(self):
        "The host is not at r1 any more, and r1 knows it."
        self.h1.cmd_raises("ip addr flush dev h1-eth0")
        for family in FAMILIES:
            net = self.address.net(family).split("/", maxsplit=1)[0]
            get_topogen().gears["r1"].cmd_raises("ip neigh del %s dev br100" % net)

    def expect_neighbor(self, count, what):
        "ce has count paths for the address."
        net = self.address.net("ipv4")
        topotest.expect_within(lambda: neighbor_paths(net), count, 10, what)

    def expect_local(self, what):
        "r1 sends to the host itself, in the tenant and no way to the leaf in vrf-red."
        self.address.expect("", what)
        for family in FAMILIES:
            net = self.address.net(family).split("/", maxsplit=1)[0]
            got = (
                get_topogen()
                .gears["r1"]
                .cmd_raises("ip -%s route get %s vrf vrf-blue" % (family[-1], net))
            )
            assert "dev br100" in got, "%s: %s" % (what, got)


@pytest.fixture(name="host")
def fixture_host(request):
    names = [item.nodeid for item in request.session.items]
    host = Host(10 + names.index(request.node.nodeid) % 200)
    yield host
    host.h1.cmd_raises("ip addr flush dev h1-eth0")
    for leaf in list(host.address.sent):
        host.address.withdraw(leaf)


def test_host_moves_here(host):
    """The host leaves a and speaks at r1. r1 announces it with a higher number and
    sends to it itself, though the route of a is still there. The neighbor of the
    tenant loses the host route, as when a withdraws it."""
    host.announce("a", 4)
    host.address.expect("a", "the host is at a")
    host.expect_neighbor(1, "ce, the host is at a")
    host.comes()
    host.expect_local("the host is here")
    host.expect_neighbor(0, "ce, the host is here")
    host.address.withdraw("a")
    host.expect_local("a has withdrawn its route")


def test_host_moves_on(host):
    "The host moves to r1 and on to b: the route of b counts, that of a does not."
    host.announce("a", 4)
    host.address.expect("a", "the host is at a")
    host.comes()
    host.expect_local("the host is here")
    host.announce("b", 40)
    host.address.expect("b", "the host is at b")
    host.expect_neighbor(1, "ce, the host is at b")


def test_host_goes(host):
    "The host moves to r1 and goes. The route of a is all there is of it."
    host.announce("a", 4)
    host.address.expect("a", "the host is at a")
    host.comes()
    host.expect_local("the host is here")
    host.goes()
    host.address.expect("a", "the host has gone")


def test_older_route_comes_behind(host):
    "The older route of a comes again when the host is here."
    host.announce("a", 4)
    host.address.expect("a", "the host is at a")
    host.comes()
    host.expect_local("the host is here")
    host.address.withdraw("a")
    host.announce("a", 4)
    host.expect_local("the route of a is there again")
    host.announce("b", 3)
    host.expect_local("one more older route")


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
