#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
bgpd of r1 starts with graceful restart and two neighbors of its own AS. r2 is
on its link, r3 is behind r2:

    r1 ---- s1 (10.0.1.0/24) ---- r2 ---- s2 (10.0.2.0/24) ---- r3

r1 reaches r3 only by the route to s2 that r2 sends. So the routes of r2 have to
be selected while r3 has no session yet: r1 can not wait for the End-of-RIB of
both before it selects the first route.

r1 defers no route of a neighbor that restarts as well. So bgp of r2 and r3 is
enabled first: they say that they restart for their restart time, 1 s, from then on.
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

DEFAULT_BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"

# far below select-defer-time, which is 120 s
LIMIT = 40


def build_topo(tgen):
    for name in ("r1", "r2", "r3"):
        tgen.add_router(name)
    for number, ends in enumerate((("r1", "r2"), ("r2", "r3")), 1):
        switch = tgen.add_switch("s%d" % number)
        for name in ends:
            switch.add_link(tgen.gears[name])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    tgen.gears["r2"].cmd_raises("sysctl -w net.ipv4.ip_forward=1")
    for name in ("r1", "r2", "r3"):
        tgen.gears[name].load_frr_config(os.path.join(CWD, name, "frr.conf"))
    # r1 is the last one: the others are there when it starts
    for name in ("r2", "r3"):
        tgen.gears[name].start()


def teardown_module(_mod):
    get_topogen().stop_topology()


def _selected(prefix):
    out = get_topogen().gears["r1"].vtysh_cmd("show bgp ipv4 unicast json", isjson=True)
    paths = out.get("routes", {}).get(prefix, [])
    return any(path.get("bestpath") for path in paths)


def _restarts(address):
    "Whether the neighbor of r1 says that it restarts"
    r1 = get_topogen().gears["r1"]
    out = r1.vtysh_cmd("show bgp neighbors %s json" % address, isjson=True)
    return out[address]["gracefulRestartInfo"]["rBit"]


def _way_back():
    "The way of r3 to r1, once zebra has set the address of the link"
    r3 = get_topogen().gears["r3"]
    r3.cmd("ip route replace 10.0.1.0/24 via 10.0.2.2")
    return "10.0.2.2" in r3.cmd("ip route show 10.0.1.0/24")


def test_routes_of_the_neighbor_behind():
    "r1 has the route of r3 soon, long before the time for a wait is over"
    r1 = get_topogen().gears["r1"]

    _, there = topotest.run_and_expect(_way_back, True, count=60, wait=1)
    assert there, "r3 has no route to r1"
    for name in ("r2", "r3"):
        enable = {"frr-bgp:bgp": {"admin-state": "enable"}}
        edit_ok(get_topogen().gears[name], "merge", DEFAULT_BGP, enable)
    r1.start()
    begin = time.monotonic()
    for prefix, name in (("10.0.2.0/24", "r2"), ("172.16.3.1/32", "r3")):
        _, there = topotest.run_and_expect(
            lambda: _selected(prefix), True, count=400, wait=1
        )
        assert there, "r1 never selected the route of %s" % name
        logger.info("the route of %s after %.1f s", name, time.monotonic() - begin)
    took = time.monotonic() - begin
    for address in ("10.0.1.2", "10.0.2.3"):
        assert not _restarts(address), "%s restarted as well" % address
    assert took < LIMIT, "r1 selected the route of r3 after %.1f s" % took


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
