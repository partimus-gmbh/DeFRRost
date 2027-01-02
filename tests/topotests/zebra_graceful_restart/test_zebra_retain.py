#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_zebra_retain.py
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
test_zebra_retain.py: zebra ends while sharpd is connected. With --retain the
kernel keeps sharpd's routes and the nexthop groups they use, without it both go.
"""

import json
import os
import signal
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.sharpd]

ROUTES = {"10.1.0.%u" % n for n in range(10)}

# so many that zebra still writes them when it is told to end
MORE_ROUTES = 20000


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    "Set up and tear down the topology"
    tgen = Topogen(
        {"s1": ("r1",), "s2": ("r1",), "s3": ("r1",)}, request.module.__name__
    )
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config(extra_daemons=["sharpd"])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    "Skip the test if a router failed before"
    if tgen.routers_have_failure():
        pytest.skip("skipped because of previous test failure")


def _kernel(r1, what):
    return json.loads(r1.cmd("ip -j %s" % what) or "[]")


def _sharp_routes(r1):
    "The routes of sharpd in the kernel, with the group of each"
    return {
        route["dst"]: route.get("nhid")
        for route in _kernel(r1, "-4 route show")
        if route["dst"] in ROUTES
    }


def _groups(r1):
    return {nexthop["id"] for nexthop in _kernel(r1, "nexthop show")}


def _install(r1):
    def group_is_installed():
        output = r1.vtysh_cmd("show nexthop-group rib sharp json", isjson=True) or {}
        if any(nhg.get("installed") for nhg in output.get("default", {}).values()):
            return None
        # sharpd says a group once, and not before it is connected to zebra again
        r1.vtysh_cmd(
            "configure terminal\n"
            "no nexthop-group two\n"
            "nexthop-group two\n"
            "nexthop 192.168.1.2 r1-eth0\n"
            "nexthop 192.168.2.2 r1-eth1\n"
        )
        return "no group is installed"

    _, result = topotest.run_and_expect(group_is_installed, None, count=30, wait=1)
    assert result is None, result
    r1.vtysh_cmd("sharp install routes 10.1.0.0 nexthop-group two 10")

    def routes_are_there():
        routes = _sharp_routes(r1)
        if set(routes) != ROUTES:
            return "the kernel has %s" % sorted(routes)
        return None if all(routes.values()) else "a route without a group"

    _, result = topotest.run_and_expect(routes_are_there, None, count=30, wait=1)
    assert result is None, result


@pytest.mark.parametrize("retain", [False, True], ids=["plain", "retain"])
def test_zebra_ends_with_a_client(tgen, retain):
    "What the kernel has of sharpd's routes and groups when zebra ended by itself"
    r1 = tgen.gears["r1"]
    options = r1.net.daemons_options.get("zebra", "")

    kill_router_daemons(tgen, "r1", ["zebra"], save_config=False)
    r1.net.daemons_options["zebra"] = (
        options + (" --retain" if retain else "")
    ).strip()
    try:
        start_router_daemons(tgen, "r1", ["zebra"])
        _install(r1)
        routes = _sharp_routes(r1)
        groups = set(routes.values())
        zebra = r1.claim_locked_pidfile("/var/run/frr/zebra.pid")
        r1.vtysh_cmd(
            "sharp install routes 10.2.0.0 nexthop 192.168.3.2 %u" % MORE_ROUTES
        )
        assert zebra.signal(signal.SIGTERM), "zebra is not there"

        _, runs = topotest.run_and_expect(zebra.running, False, count=60, wait=1)
        assert not runs, "zebra does not end"
        if retain:
            assert _sharp_routes(r1) == routes, "the kernel lost routes"
            assert groups <= _groups(r1), "the kernel lost groups"
        else:
            assert _sharp_routes(r1) == {}, "the kernel still has routes"
            assert not groups & _groups(r1), "the kernel still has groups"
    finally:
        r1.net.daemons_options["zebra"] = options
        kill_router_daemons(tgen, "r1", ["zebra"], save_config=False)
        start_router_daemons(tgen, "r1", ["zebra"])


def test_memory_leak(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
