#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The table of VRF red has a route of VRF blue too, sent by the table's number.
blue goes with that route: red keeps its table with its own routes, takes new
ones, and has them all again beside a blue that comes back.

r1 runs mgmtd, zebra and sharpd, the VRFs and an interface in each are its own.
"""

import json
import os
import sys

import pytest
from lib import topotest
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

pytestmark = [pytest.mark.mgmtd, pytest.mark.sharpd]

TABLE = {"red": 1010, "blue": 1020}
NET = {"red": "10.78.1", "blue": "10.78.2"}

CONNECTED = "10.78.1.0/24"
OF_RED = "198.51.100.1/32"
OF_RED_LATER = "198.51.100.2/32"
OF_BLUE = "203.0.113.1/32"


def vrf_comes(r1, name):
    "The VRF device and an interface in it with an address"
    r1.cmd_raises("ip link add %s type vrf table %d" % (name, TABLE[name]))
    r1.cmd_raises("ip link set %s up" % name)
    r1.cmd_raises("ip link add d-%s type dummy" % name)
    r1.cmd_raises("ip link set d-%s master %s up" % (name, name))
    r1.cmd_raises("ip addr add %s.1/24 dev d-%s" % (NET[name], name))


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    for name in TABLE:
        vrf_comes(r1, name)
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "sharpd"])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def zebra_runs(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def sharp_route(r1, vrf, prefix, table=None):
    out = r1.vtysh_cmd(
        "sharp install routes vrf %s %s nexthop %s.9 1%s"
        % (vrf, prefix.split("/")[0], NET[vrf], " table %d" % table if table else "")
    )
    assert "%" not in out, out


def zebra_has(r1):
    "The prefixes with a selected route in red, without red's own addresses"
    routes = json.loads(r1.vtysh_cmd("show ip route vrf red json") or "{}")
    return sorted(
        prefix
        for prefix, entries in routes.items()
        if any(e.get("selected") and e["protocol"] != "local" for e in entries)
    )


def kernel_has(r1):
    "The prefixes of sharpd and of the interface in the kernel's table of red"
    routes = json.loads(r1.cmd_raises("ip -j -4 route show table %d" % TABLE["red"]))
    return sorted(
        r["dst"] if "/" in r["dst"] else r["dst"] + "/32"
        for r in routes
        if r.get("type", "unicast") == "unicast"
    )


def expect(func, want, what):
    _, got = topotest.run_and_expect(func, want, count=40, wait=0.5)
    assert got == want, what


def red_has(r1, routes, what):
    expect(lambda: zebra_has(r1), sorted(routes), "%s, in zebra" % what)
    expect(lambda: kernel_has(r1), sorted(routes), "%s, in the kernel" % what)


def test_two_vrfs_in_one_table(tgen):
    r1 = tgen.gears["r1"]
    sharp_route(r1, "red", OF_RED)
    sharp_route(r1, "blue", OF_BLUE, table=TABLE["red"])
    red_has(r1, [CONNECTED, OF_RED, OF_BLUE], "both VRFs have a route in red's table")


def test_the_other_vrf_goes(tgen):
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link del d-blue && ip link del blue")
    expect(
        lambda: "blue" in r1.vtysh_cmd("show vrf"),
        False,
        "zebra has no VRF blue any more",
    )
    red_has(r1, [CONNECTED, OF_RED], "red keeps its own routes alone")


def test_a_new_route_in_the_table_left(tgen):
    r1 = tgen.gears["r1"]
    sharp_route(r1, "red", OF_RED_LATER)
    red_has(r1, [CONNECTED, OF_RED, OF_RED_LATER], "red takes a new route")


def test_the_other_vrf_comes_back(tgen):
    r1 = tgen.gears["r1"]
    vrf_comes(r1, "blue")
    expect(lambda: "blue" in r1.vtysh_cmd("show vrf"), True, "zebra has VRF blue again")
    sharp_route(r1, "blue", OF_BLUE, table=TABLE["red"])
    red_has(
        r1,
        [CONNECTED, OF_RED, OF_RED_LATER, OF_BLUE],
        "blue has a route in red's table again",
    )


def test_the_vrf_of_the_table_goes(tgen):
    "blue's route has the table alone, and blue goes then."
    r1 = tgen.gears["r1"]
    for name in ("red", "blue"):
        r1.cmd_raises("ip link del d-%s && ip link del %s" % (name, name))
        expect(
            lambda: name in r1.vtysh_cmd("show vrf"),
            False,
            "zebra has no VRF %s" % name,
        )
    assert not tgen.routers_have_failure(), tgen.errors


if __name__ == "__main__":
    sys.exit(pytest.main(["-s", *sys.argv[1:]]))
