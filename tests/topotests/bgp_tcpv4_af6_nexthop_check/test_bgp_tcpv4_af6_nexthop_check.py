#!/usr/bin/env python
# SPDX-License-Identifier: ISC

import os
import sys
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.common_config import run_frr_cmd

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    # Load configuration from frr.conf files
    router_list = tgen.routers()
    for router in router_list.values():
        router.load_frr_config(extra_daemons=[("bgpd", "--model")])

    # Start routers (this starts the daemons)
    tgen.start_router()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def established(router, address):
    "A check: router's IPv4 unicast session to address is Established."

    def check():
        bgp = run_frr_cmd(router, "show bgp vrf all summary json", isjson=True)
        try:
            state = bgp["default"]["ipv4Unicast"]["peers"][address]["state"]
        except (KeyError, TypeError):
            return False
        return state == "Established"

    return check


def without_ipv6(router, ifname):
    "A check: zebra of router shows no IPv6 address on ifname."

    def check():
        out = run_frr_cmd(router, "show interface %s json" % ifname, isjson=True)
        try:
            addrs = out[ifname]["ipAddresses"]
        except (KeyError, TypeError):
            return False
        return not any(":" in a.get("address", "") for a in addrs)

    return check


def nexthop_failures(router, address):
    "How often bgpd of router refused a connection to address for its next hop."
    path = os.path.join(get_topogen().logdir, router.name, "bgpd.log")
    with open(path, errors="replace") as fh:
        return fh.read().count("%s: nexthop_set failed" % address)


def test_bgp_session_blocked_without_ipv6():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    # The next hop is checked when a connection opens: the session is up
    # first, and the connection looked at below is opened after the IPv6
    # addresses are gone, whenever the session came up at the start.
    success, _ = topotest.run_and_expect(
        established(r1, "10.0.0.2"), True, count=60, wait=1
    )
    assert success, "BGP session should establish with link-local IPv6"

    r1.run("ip -6 addr flush dev r1-eth0 2>/dev/null || true")
    r2.run("ip -6 addr flush dev r2-eth0 2>/dev/null || true")
    r1.run("sysctl -w net.ipv6.conf.r1-eth0.disable_ipv6=1 2>/dev/null || true")
    r2.run("sysctl -w net.ipv6.conf.r2-eth0.disable_ipv6=1 2>/dev/null || true")

    for router, ifname in ((r1, "r1-eth0"), (r2, "r2-eth0")):
        success, _ = topotest.run_and_expect(
            without_ipv6(router, ifname), True, count=30, wait=1
        )
        assert success, "%s still has IPv6 addresses" % ifname

    # The session up before keeps its connection: reset it.
    failures = nexthop_failures(r1, "10.0.0.2")
    r1.vtysh_cmd("clear bgp 10.0.0.2")

    def check():
        if nexthop_failures(r1, "10.0.0.2") <= failures:
            return False
        bgp = run_frr_cmd(r1, "show bgp vrf all summary json", isjson=True)
        try:
            state = bgp["default"]["ipv4Unicast"]["peers"]["10.0.0.2"]["state"]
            return state in ["Connect", "Active", "Idle"]
        except (KeyError, TypeError):
            return False

    success, _ = topotest.run_and_expect(
        functools.partial(check), True, count=30, wait=1
    )
    assert success, "BGP session should be blocked without IPv6 addresses"


def test_bgp_session_established_with_ipv6():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    r1.run("sysctl -w net.ipv6.conf.r1-eth0.disable_ipv6=0 2>/dev/null || true")
    r2.run("sysctl -w net.ipv6.conf.r2-eth0.disable_ipv6=0 2>/dev/null || true")

    r1.vtysh_cmd(
        """
        configure terminal
        interface r1-eth0
          ipv6 address fd00::1/64
        exit
    """
    )

    r2.vtysh_cmd(
        """
        configure terminal
        interface r2-eth0
          ipv6 address fd00::2/64
        exit
    """
    )

    def check():
        bgp = run_frr_cmd(r1, "show bgp vrf all summary json", isjson=True)
        try:
            return (
                bgp["default"]["ipv4Unicast"]["peers"]["10.0.0.2"]["state"]
                == "Established"
            )
        except (KeyError, TypeError):
            return False

    success, _ = topotest.run_and_expect(
        functools.partial(check), True, count=60, wait=1
    )
    assert success, "BGP session should establish with IPv6 addresses"
