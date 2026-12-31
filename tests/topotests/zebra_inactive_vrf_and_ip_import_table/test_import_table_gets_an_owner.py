#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The default VRF imports kernel table 100. A VRF comes with that table as its own
and goes again. A copy of a route of the table is in the default VRF, in zebra and
in the kernel, as long as the table is no VRF's, and never longer.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.router_model import table_import, table_import_delete
from lib.topogen import Topogen

pytestmark = [pytest.mark.staticd]

FIRST = "198.51.100.0/24"
LATER = "203.0.113.0/24"
SAID = "imports kernel table 100, which is the own table of VRF red"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add d-own type dummy")
    r1.cmd_raises("ip link set d-own up")
    r1.cmd_raises("ip addr add 10.79.1.1/24 dev d-own")
    r1.load_frr_config()
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def zebra_runs(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def copies(r1):
    "The copies in the default VRF, those of zebra and those of the kernel"
    routes = json.loads(r1.vtysh_cmd("show ip route json") or "{}")
    kernel = json.loads(r1.cmd_raises("ip -j -4 route show table main"))
    return (
        sorted(p for p in routes if any(e["protocol"] == "table" for e in routes[p])),
        sorted(r["dst"] for r in kernel if r["dst"] in (FIRST, LATER)),
    )


def expect_copies(r1, prefixes, what):
    want = (sorted(prefixes), sorted(prefixes))
    _, got = topotest.run_and_expect(lambda: copies(r1), want, count=40, wait=0.5)
    assert got == want, what


def times_said(r1):
    return r1.net.getLog("log", "zebra").count(SAID)


def test_the_table_is_of_no_vrf(tgen):
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip route add %s via 10.79.1.2 table 100" % FIRST)
    expect_copies(r1, [FIRST], "the import has the route of the table")
    assert times_said(r1) == 0


def test_a_vrf_takes_the_table(tgen):
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add red type vrf table 100")
    r1.cmd_raises("ip link set red up")
    expect_copies(r1, [], "the table is of VRF red, its routes are not imported")
    assert times_said(r1) == 1


def test_the_import_goes_and_comes(tgen):
    r1 = tgen.gears["r1"]
    table_import_delete(r1, "ipv4-unicast", 100)
    expect_copies(r1, [], "nothing is left of the import")
    table_import(r1, "ipv4-unicast", 100)
    _, said = topotest.run_and_expect(lambda: times_said(r1), 2, count=20, wait=0.5)
    assert said == 2
    expect_copies(r1, [], "the import takes no route of VRF red")


def test_the_vrf_goes(tgen):
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link del red")
    r1.cmd_raises("ip route add %s via 10.79.1.2 table 100" % LATER)
    expect_copies(r1, [FIRST, LATER], "the table is of no VRF again")
    assert times_said(r1) == 2


def test_memory_leak(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
