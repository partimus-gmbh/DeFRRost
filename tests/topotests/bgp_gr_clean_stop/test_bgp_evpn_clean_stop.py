#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The routed traffic of an EVPN tenant while bgpd of a PE with graceful restart is
away, after a SIGTERM as after a SIGKILL: nothing is lost, in IPv4 and in IPv6.

    h1 --- pe1 === pe2 --- h2

Each host is in a subnet of its own in the VRF tenant (L3VNI 1000), which the PEs
tell each other as IP prefix routes. bgpd of pe1 ends, its VRF keeps the routes, the
next hop and the router MAC of pe2.
"""

import json
import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from clean_stop_lib import ENDS, Pings, stays
from lib import topotest
from lib.common_config import start_router_daemons
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

# seconds
START = 60

SUBNETS = ("192.168.2.0/24", "fd00:2::/64")
H2 = ("192.168.2.2", "fd00:2::2")


def build_topo(tgen):
    for number in (1, 2):
        tgen.add_router("pe%d" % number)
        tgen.add_host(
            "h%d" % number,
            "192.168.%d.2/24" % number,
            "via 192.168.%d.1" % number,
        )
    for name, ends in (
        ("s1", ("pe1", "pe2")),
        ("s2", ("pe1", "h1")),
        ("s3", ("pe2", "h2")),
    ):
        switch = tgen.add_switch(name)
        for end in ends:
            switch.add_link(tgen.gears[end])


@pytest.fixture(scope="module")
def tgen(request):
    topo = Topogen(build_topo, request.module.__name__)
    topo.start_topology()
    for number in (1, 2):
        router, host = topo.gears["pe%d" % number], topo.gears["h%d" % number]
        for line in (
            "ip link add tenant type vrf table 1001",
            "ip link set tenant up",
            "ip link add br1000 type bridge stp_state 0",
            "ip link set br1000 addrgenmode none master tenant up",
            "ip link add vxlan1000 type vxlan id 1000 dstport 4789 "
            "local 10.100.0.%d nolearning" % number,
            "ip link set vxlan1000 master br1000 addrgenmode none up",
            "ip link set pe%d-eth1 master tenant" % number,
            "sysctl -w net.ipv4.ip_forward=1",
            "sysctl -w net.ipv6.conf.all.forwarding=1",
        ):
            router.cmd_raises(line)
        host.cmd_raises(
            "ip addr add fd00:%d::2/64 dev h%d-eth0 nodad" % (number, number)
        )
        host.cmd_raises("ip -6 route add default via fd00:%d::1" % number)
        router.load_frr_config(os.path.join(CWD, "evpn", router.name, "frr.conf"))
    topo.start_router()
    yield topo
    topo.stop_topology()


def _tenant(router):
    "The subnet of h2 in the VRF of the tenant, as the kernel has it from bgpd."
    there = set()
    for family in ("-4", "-6"):
        out = router.cmd_raises("ip %s -j route show table 1001 proto bgp" % family)
        there |= {route["dst"] for route in json.loads(out.strip() or "[]")}
    return [subnet for subnet in SUBNETS if subnet in there]


def _selected(router, subnets):
    "Those of subnets that bgpd of router has selected a path for in the tenant."
    there = []
    for family, subnet in zip(("ipv4", "ipv6"), subnets):
        shown = router.vtysh_cmd(
            "show bgp vrf tenant %s unicast json" % family, isjson=True
        )
        if any(
            path.get("bestpath") for path in shown.get("routes", {}).get(subnet, [])
        ):
            there.append(subnet)
    return there


def _ready(tgen):
    "The bgpds have told each other all, and zebra has it from them."
    for name, subnets in (("pe1", SUBNETS), ("pe2", ("192.168.1.0/24", "fd00:1::/64"))):
        router = tgen.gears[name]
        topotest.expect_within(
            lambda at=router, all_of=subnets: _selected(at, all_of),
            list(subnets),
            START,
            "%s: the paths" % name,
        )
        topotest.expect_within(
            lambda at=router: '"stale":true'
            in at.vtysh_cmd("show bgp l2vpn evpn route json").replace(" ", ""),
            False,
            START,
            "%s: nothing stale" % name,
        )
    topotest.expect_within(
        lambda: _tenant(tgen.gears["pe1"]), list(SUBNETS), START, "pe1: the routes"
    )
    for target in H2:
        topotest.expect_within(
            lambda to=target: " 0% packet loss"
            in tgen.gears["h1"].cmd("ping -c 1 -W 1 %s" % to),
            True,
            START,
            "h1 reaches %s" % target,
        )


@pytest.mark.parametrize("away", (5, 15))
@pytest.mark.parametrize("end", ENDS, ids=("killed", "stopped"))
def test_traffic_of_a_tenant(tgen, end, away):
    _ready(tgen)
    pe1 = tgen.gears["pe1"]
    pings = Pings(tgen.gears["h1"], H2)
    try:
        end(tgen, "pe1", ["bgpd"])
        back = time.monotonic() + away
        kept = stays(lambda: _tenant(pe1), list(SUBNETS), away)
        # what is lost is counted over the whole time, also when the routes go at once
        time.sleep(max(0, back - time.monotonic()))
    finally:
        start_router_daemons(tgen, "pe1", ["bgpd"])
    _ready(tgen)
    lost = pings.stop()
    assert kept == list(SUBNETS), "the VRF has lost routes, %s s without answers" % lost
    assert lost == [0, 0], "%s s of IPv4 and IPv6 lost" % lost
