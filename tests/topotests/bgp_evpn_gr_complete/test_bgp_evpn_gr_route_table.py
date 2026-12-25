#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
bgpd restarts while a route map has put its routes into another table.

r1 is a graceful restarter in all its instances. A route map gives the routes
r2 sends in vrf default a table: one that belongs to no VRF, or that of the
VRF BLUE. zebra keeps them while bgpd is away, r2 takes one of them back
meanwhile. Once bgpd is back the table has what r2 still has, long before the
stale time of 500 seconds.
"""

import json
import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import edits_ok

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
from gr_complete_lib import (
    DEFAULT_BGP,
    expect,
    net_of,
    r1_mode,
    r2_first_ones,
    session_up,
    settled,
    Size,
    start,
    start_bgpd,
    topology,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

SIZE = Size(macs=3, nets=3)
BLUE_TABLE = 20
TABLES = pytest.mark.parametrize("table", [100, BLUE_TABLE], ids=["own", "BLUE"])
NETS = {net_of(number) for number in range(SIZE.nets)}
# what each restart leaves for the tests after it: {table: {prefix}}
SEEN = {}


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = topology(request.module.__name__, SIZE)
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add BLUE type vrf table %d" % BLUE_TABLE)
    r1.cmd_raises("ip link set BLUE up")
    yield tgen
    tgen.stop_topology()


def bgp_rows(r1, table):
    "The prefixes of r1's routes of bgpd in the kernel's table."
    # ip fails for a table that was never there
    rows = r1.cmd("ip -j route show table %d 2> /dev/null" % table)
    return {row["dst"] for row in json.loads(rows or "[]") if row["protocol"] == "bgp"}


def holds(r1, table, want):
    "A check: r1's kernel has exactly the routes want of bgpd in table."

    def check():
        got = bgp_rows(r1, table)
        if got == want:
            return None
        return "table %d: missing %s, left %s" % (
            table,
            sorted(want - got),
            sorted(got - want),
        )

    return check


def into_table(r1, table):
    "r1 puts the IPv4 routes of r2 into table."
    action = {
        "action": "frr-bgp-route-map:table",
        "rmap-set-action": {"frr-bgp-route-map:table": table},
    }
    entry = {"sequence": 10, "action": "permit", "set-action": [action]}
    lib = {"route-map": [{"name": "table", "entry": [entry]}]}
    family = {"ipv4-unicast": {"import-route-map": "table"}}
    neighbor = {"address": "192.168.1.2", "address-family": family}
    edits_ok(
        r1,
        [
            ("merge", "/frr-route-map:lib", {"frr-route-map:lib": lib}),
            ("merge", DEFAULT_BGP, {"frr-bgp:bgp": {"neighbor": [neighbor]}}),
        ],
    )


def test_start(tgen):
    "r1 is a restarter that has r2's routes in vrf default's table."
    r1 = tgen.gears["r1"]
    start(tgen, SIZE)
    # a wait that the end of a load opens again is over before the next case
    gr = {"graceful-restart": {"select-defer-time": 20}}
    edits_ok(r1, [("merge", DEFAULT_BGP, {"frr-bgp:bgp": gr})])
    r1_mode(r1, "instances")
    expect(session_up(tgen), "the session as a restarter", count=60)


@TABLES
def test_route_r2_took_away_leaves(tgen, table):
    "The table has what r2 has once bgpd is back."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r2_first_ones(r2, SIZE, True)
    into_table(r1, table)
    settled(holds(r1, table, NETS), "before the stop", count=60)
    r1.net.killRouterDaemons(["bgpd"])
    try:
        expect(session_up(tgen, False), "the session stays with bgpd stopped")
        r2_first_ones(r2, SIZE, False)
        # what goes with the session's end goes within these ten seconds
        topotest.run_and_expect(
            lambda: bgp_rows(r1, table) == NETS, False, count=10, wait=1
        )
        SEEN[table] = bgp_rows(r1, table)
    finally:
        start_bgpd(r1, load=False)
    expect(session_up(tgen), "the session after the start", count=90)
    expect(holds(r1, table, NETS - {net_of(0)}), "after the restart", count=60)


@TABLES
def test_routes_stay_without_bgpd(tgen, table):
    "Without bgpd the table keeps every route."
    assert table in SEEN, "the restart did not come to its end"
    assert SEEN[table] == NETS, "without bgpd"


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
