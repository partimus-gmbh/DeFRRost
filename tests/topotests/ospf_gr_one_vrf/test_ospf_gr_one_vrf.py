#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
ospfd restarts with graceful restart in one of its two VRFs.

r1 has routes of r2 in vrf default, whose instance is a graceful restarter,
and in the VRF red, whose instance is none. Its ospfd is killed, r2 takes one
network of each VRF away, and ospfd starts again.

zebra keeps the routes of vrf default meanwhile and those of red not: a VRF
keeps its routes for its own graceful restart alone. At the end of the restart
both have what r2 still has.
"""

import json
import os

import pytest
from lib import topotest
from lib.topogen import Topogen

pytestmark = [pytest.mark.ospfd]

CWD = os.path.dirname(os.path.realpath(__file__))
KEPT = {"default": "10.10.1.0/24", "red": "10.20.1.0/24"}
GONE = {"default": "10.10.2.0/24", "red": "10.20.2.0/24"}
BOTH = {vrf: {KEPT[vrf], GONE[vrf]} for vrf in KEPT}
VRFS = pytest.mark.parametrize("vrf", list(KEPT))
# what the restart left for the tests after it: {vrf: {prefix}}
SEEN = {}


def build_topo(tgen):
    "r1 and r2 with a link in each VRF."
    for name in ("r1", "r2"):
        tgen.add_router(name)
    for _ in KEPT:
        switch = tgen.add_switch("s%d" % (len(tgen.gears) - 1))
        switch.add_link(tgen.gears["r1"])
        switch.add_link(tgen.gears["r2"])


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    for name in ("r1", "r2"):
        router = tgen.gears[name]
        router.cmd_raises("ip link add red type vrf table 10")
        router.cmd_raises("ip link set red up")
        router.cmd_raises("ip link set %s-eth1 master red" % name)
        router.load_frr_config(os.path.join(CWD, name, "frr.conf"))
    r2 = tgen.gears["r2"]
    for stub in ("keep0", "gone0", "keep1", "gone1"):
        r2.cmd_raises("ip link add %s type dummy" % stub)
        if stub.endswith("1"):
            r2.cmd_raises("ip link set %s master red" % stub)
        r2.cmd_raises("ip link set %s up" % stub)
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def rows(r1, vrf):
    "The networks of r2 that r1's kernel has in vrf by OSPF."
    table = "table main" if vrf == "default" else "vrf %s" % vrf
    out = json.loads(r1.cmd_raises("ip -j route show %s" % table) or "[]")
    return {row["dst"] for row in out if row.get("protocol") == "ospf"} & BOTH[vrf]


def expect_rows(r1, vrf, want, what, count=60):
    "r1's kernel comes to have exactly the networks want of r2 in vrf."
    _, got = topotest.run_and_expect(lambda: rows(r1, vrf), want, count=count, wait=1)
    assert got == want, "%s, vrf %s: missing %s, left %s" % (
        what,
        vrf,
        sorted(want - got),
        sorted(got - want),
    )


def test_restart(tgen):
    "ospfd is killed and starts again: r1 has a full neighbor in both VRFs."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for vrf, want in BOTH.items():
        expect_rows(r1, vrf, want, "before the restart", count=90)
    r1.net.killRouterDaemons(["ospfd"])
    try:
        for stub in ("gone0", "gone1"):
            r2.cmd_raises("ip link set %s down" % stub)
        # what goes with the session's end goes within these ten seconds
        topotest.run_and_expect(lambda: rows(r1, "red"), set(), count=10, wait=1)
        for vrf in KEPT:
            SEEN[vrf] = rows(r1, vrf)
    finally:
        error = r1.net.startRouterDaemons(["ospfd"])
    assert not error, "starting ospfd: %s" % error

    def full():
        got = []
        for vrf in KEPT:
            out = r1.vtysh_cmd("show ip ospf vrf %s neighbor json" % vrf, isjson=True)
            got.append("Full/" in json.dumps(out))
        return got

    _, got = topotest.run_and_expect(full, [True, True], count=90, wait=1)
    assert got == [True, True], "full neighbors in %s: %s" % (list(KEPT), got)


def test_routes_of_the_restarter_stay(tgen):
    "Without ospfd vrf default keeps its routes."
    assert "default" in SEEN, "the restart did not come to its end"
    assert SEEN["default"] == BOTH["default"], "without ospfd"


def test_routes_without_graceful_restart_go(tgen):
    "Without ospfd the VRF red has no routes."
    assert "red" in SEEN, "the restart did not come to its end"
    assert SEEN["red"] == set(), "without ospfd"


@VRFS
def test_route_r2_took_away_leaves(tgen, vrf):
    "ospfd is back: the VRF has what r2 has, before the grace period is over."
    assert vrf in SEEN, "the restart did not come to its end"
    expect_rows(tgen.gears["r1"], vrf, {KEPT[vrf]}, "after the restart")


def test_memory_leak(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
