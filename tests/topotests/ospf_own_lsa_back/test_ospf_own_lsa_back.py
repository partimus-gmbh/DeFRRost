#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
"""
A part of the network that was away comes back with an old opaque LSA of r1.

    r1 --- s1 --- r2 --- s2 --- r3

ospfd of r1 and r2 start again while r3 is away. r3 has an instance with a higher
number than the one that r1 has just made when r3 is back. r1 has to take it at
once and make its own again above it: MinLSArrival counts for what r1 received, not
for what it made itself. Otherwise all routers have the old one until r2 sends it
again, which takes r2 15 seconds.
"""

import pytest
from lib.mgmt_edit import config
from lib.topogen import Topogen, get_topogen
from lib.topotest import expect_within

pytestmark = [pytest.mark.ospfd]

R1_ID = "10.255.0.1"
# the same behind a restart, which the ID of a traffic engineering LSA is not
INFO_ID = "4.0.0.0"
FIRST = 0x80000001
LIMIT = 60
AT_ONCE = 5


def setup_module(mod):
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r2", "r3")}, mod.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()


def teardown_module():
    get_topogen().stop_topology()


def info_lsa(router):
    "The number of the Router Information LSA of r1 that router has, 0 for none."
    shown = router.vtysh_cmd("show ip ospf database opaque-area json", isjson=True)
    areas = shown.get("areaLocalOpaqueLsa", {}).get("areas", {})
    numbers = [
        int(lsa["lsaSeqNumber"], 16)
        for lsas in areas.values()
        for lsa in lsas
        if (lsa["linkStateId"], lsa["advertisingRouter"]) == (INFO_ID, R1_ID)
    ]
    return max(numbers, default=0)


def another_address(r1, last, *seen_by):
    "r1 makes its LSA again, with another address of a PCE."
    before = info_lsa(r1)
    config(
        r1,
        """
        configure terminal
        router ospf
         pce address 10.255.1.%d
        """
        % last,
    )
    for router in seen_by:
        expect_within(
            lambda router=router: info_lsa(router) > before,
            True,
            LIMIT,
            desc="LSA of r1 with another address on %s" % router.name,
        )


def test_old_instance_comes_back():
    tgen = get_topogen()
    r1, r2, r3 = (tgen.gears[name] for name in ("r1", "r2", "r3"))
    expect_within(lambda: info_lsa(r3) > 0, True, LIMIT, desc="LSA of r1 on r3")
    for last in range(2, 6):
        another_address(r1, last, r3)
    old = info_lsa(r3)

    r3.link_enable("r3-eth0", enabled=False)
    for router in (r1, r2):
        router.net.killRouterDaemons(["ospfd"])
    for router in (r1, r2):
        error = router.net.startRouterDaemons(["ospfd"])
        assert error == "", error
    expect_within(lambda: info_lsa(r2) > 0, True, LIMIT, desc="LSA of r1 on r2")
    another_address(r1, 6, r2)
    assert info_lsa(r1) < old and info_lsa(r3) == old

    r3.link_enable("r3-eth0")
    expect_within(
        lambda: info_lsa(r2) >= old, True, LIMIT, desc="old LSA on r2", wait=0.1
    )
    expect_within(
        lambda: info_lsa(r2) > old,
        True,
        AT_ONCE,
        desc="LSA of r1 above the old one",
        wait=0.1,
    )


def test_old_instance_flushed():
    """
    ospfd of r1 alone starts again. It flushes what r2 has from before, and r2 keeps
    that at MaxAge for a minute. The instance that r1 makes has to go above it.
    """
    tgen = get_topogen()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    old = info_lsa(r2)
    assert old > FIRST + 4

    r1.net.killRouterDaemons(["ospfd"])
    error = r1.net.startRouterDaemons(["ospfd"])
    assert error == "", error
    expect_within(
        lambda: info_lsa(r2) > old, True, 20, desc="LSA of r1 above the flushed one"
    )


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
