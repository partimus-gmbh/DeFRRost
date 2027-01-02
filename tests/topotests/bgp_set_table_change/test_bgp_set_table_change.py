#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A route whose import route map puts it in another table of zebra is in one
table: the one of the best path. The route of the table before goes.

Two speakers of one AS beside r1. The community of a route says its table.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import bgp_feed, topotest
from lib.mgmt_edit import config_loads_ok
from lib.topogen import Topogen

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
]

R1 = "10.0.1.1"
SPEAKERS = {"s1": "10.0.1.2", "s2": "10.0.1.3"}
TABLES = (1001, 1002)
FAMILIES = {"ipv4": "10.%d.0.0/24", "ipv6": "2001:db8:%d::/64"}


def build_topo(tgen):
    "r1 and the speakers on one link."
    switch = tgen.add_switch("sw1")
    switch.add_link(tgen.add_router("r1"))
    for name, address in SPEAKERS.items():
        switch.add_link(tgen.add_host(name, address + "/24", "via " + R1))


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(scope="module", name="feeds")
def fixture_feeds(tgen):
    "The speakers, their sessions with r1 up."
    r1 = tgen.gears["r1"]
    config_loads_ok(r1)
    feeds = {
        name: bgp_feed.Feed(tgen.gears[name], address, R1, 65002)
        for name, address in SPEAKERS.items()
    }
    expect(check_sessions, r1)
    yield feeds
    for feed in feeds.values():
        feed.stop()


def expect(check, *args, count=60):
    "Run check(*args) until it answers None."
    _, result = topotest.run_and_expect(lambda: check(*args), None, count=count, wait=1)
    assert result is None, result


def check_sessions(router):
    "Both sessions are up."
    out = router.vtysh_cmd("show bgp ipv4 unicast summary json", isjson=True)
    peers = {address: {"state": "Established"} for address in SPEAKERS.values()}
    return topotest.json_cmp(out, {"peers": peers})


def tables_of(router, prefix):
    "The tables zebra has a route of bgpd for prefix in."
    family = "ipv6" if ":" in prefix else "ip"
    got = []
    for table in TABLES:
        out = router.vtysh_cmd(
            "show %s route table %d json" % (family, table), isjson=True
        )
        if any(route.get("protocol") == "bgp" for route in out.get(prefix, [])):
            got.append(table)
    return got


def check_tables(router, prefix, want):
    "The tables of prefix are want."
    got = tables_of(router, prefix)
    return None if got == want else "%s is in the tables %s" % (prefix, got)


def announce(name, prefix, table, med=0):
    "The UPDATE of the speaker name with a route for the table."
    next_hop = SPEAKERS[name]
    if ":" in prefix:
        next_hop = "2001:db8:1::" + next_hop[-1]
    return bgp_feed.announce(
        prefix, next_hop, as_path=[65002], communities=[(65002, table)], med=med
    )


@pytest.mark.parametrize("family", list(FAMILIES))
def test_path_changes_its_table(tgen, feeds, family):
    "The speaker sends the route again with the other community."
    r1, prefix = tgen.gears["r1"], FAMILIES[family] % 11
    for table in TABLES + TABLES[:1]:
        feeds["s1"].send(announce("s1", prefix, table))
        expect(check_tables, r1, prefix, [table], count=20)
    feeds["s1"].send(bgp_feed.withdraw(prefix))
    expect(check_tables, r1, prefix, [])


@pytest.mark.parametrize("family", list(FAMILIES))
def test_best_path_of_another_table(tgen, feeds, family):
    "The best path changes to one of the other table and back."
    r1, prefix = tgen.gears["r1"], FAMILIES[family] % 12
    feeds["s1"].send(announce("s1", prefix, TABLES[0], med=20))
    expect(check_tables, r1, prefix, [TABLES[0]])
    feeds["s2"].send(announce("s2", prefix, TABLES[1], med=10))
    expect(check_tables, r1, prefix, [TABLES[1]], count=20)
    feeds["s2"].send(bgp_feed.withdraw(prefix))
    expect(check_tables, r1, prefix, [TABLES[0]], count=20)
    feeds["s1"].send(bgp_feed.withdraw(prefix))
    expect(check_tables, r1, prefix, [])


@pytest.mark.parametrize("family", list(FAMILIES))
def test_path_changes_its_table_and_goes(tgen, feeds, family):
    "The route is in the other table for the time of one UPDATE."
    r1, prefix = tgen.gears["r1"], FAMILIES[family] % 13
    feeds["s1"].send(announce("s1", prefix, TABLES[0]))
    expect(check_tables, r1, prefix, [TABLES[0]])
    feeds["s1"].send(announce("s1", prefix, TABLES[1]) + bgp_feed.withdraw(prefix))
    expect(check_tables, r1, prefix, [], count=20)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
