#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
"""
ospf6d starts again, and its neighbor still has what it originated before.

    r1 --- s1 --- r2

The LSAs that the neighbor sends back are newer than those that r1 has just made.
r1 has to take each at once and make its own again above it. MinLSArrival of r1 is
a minute: it counts for what r1 received, not for what it made itself. Otherwise
r1 stays in Loading for that minute.
"""

import pytest
from lib.mgmt_edit import config
from lib.topogen import Topogen, get_topogen
from lib.topotest import expect_within

pytestmark = [pytest.mark.ospf6d]

R1_ID = "10.255.0.1"
LIMIT = 20


def setup_module(mod):
    tgen = Topogen({"s1": ("r1", "r2")}, mod.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()


def teardown_module():
    get_topogen().stop_topology()


def states(router):
    shown = router.vtysh_cmd("show ipv6 ospf6 neighbor json", isjson=True)
    return [neighbor["state"] for neighbor in shown.get("neighbors", [])]


def router_lsa(router):
    "The number of the Router-LSA of r1 that router has, 0 for none."
    shown = router.vtysh_cmd(
        "show ipv6 ospf6 database router adv-router %s internal json" % R1_ID,
        isjson=True,
    )
    numbers = [
        lsa["lsSequenceNumber"]
        for area in shown.get("areaScopedLinkStateDb", [])
        for lsa in area["lsa"]
    ]
    return max(numbers, default=0)


def test_restart():
    tgen = get_topogen()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    expect_within(lambda: states(r1), ["Full"], 60, desc="neighbors of r1")

    for cost in (20, 30, 40, 50):
        before = router_lsa(r2)
        config(
            r1,
            """
            configure terminal
            interface r1-eth0
             ipv6 ospf6 cost %d
            """
            % cost,
        )
        expect_within(
            lambda before=before: router_lsa(r2) > before,
            True,
            LIMIT,
            desc="Router-LSA of r1 with another cost",
        )
    before = router_lsa(r2)

    r1.net.killRouterDaemons(["ospf6d"])
    assert router_lsa(r2) == before, "r2 lost what r1 had originated"
    error = r1.net.startRouterDaemons(["ospf6d"])
    assert error == "", error

    expect_within(lambda: states(r1), ["Full"], LIMIT, desc="neighbors of r1")
    expect_within(
        lambda: router_lsa(r2) > before,
        True,
        LIMIT,
        desc="Router-LSA of r1 above the one from before",
    )


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
