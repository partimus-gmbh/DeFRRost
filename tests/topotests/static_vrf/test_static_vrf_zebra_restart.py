#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
staticd gives a new zebra the routes of every VRF.

r1 runs zebra, mgmtd and staticd with the routes of r1/frr.conf: two in
the default VRF with next hops in the VRFs red and blue, two in red with
next hops in blue, two in blue with next hops in red. The VRF devices stay
while zebra is away.

- zebra stops and starts again. At its start it removes from the kernel
  the routes the zebra before installed; staticd stays and gives the new
  zebra each route again: zebra has all six routes selected and installed,
  those of red and blue as those of the default VRF.
"""

import json

import pytest
from lib import topotest
from lib.common_config import kill_router_daemons
from lib.topogen import Topogen
from lib.topotest import platform_has_vrf

pytestmark = [pytest.mark.staticd, pytest.mark.mgmtd]

# the routes of r1/frr.conf per VRF (None: the default VRF)
ROUTES = {
    None: ["198.51.100.1/32", "198.51.100.2/32"],
    "red": ["203.0.113.1/32", "203.0.113.2/32"],
    "blue": ["203.0.113.129/32", "203.0.113.130/32"],
}


def setup_module(module):
    if not platform_has_vrf():
        pytest.skip("platform does not support VRF")


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    topodef = {"s1": ("r1",), "s2": ("r1",)}

    tgen = Topogen(topodef, request.module.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    r1.net.add_l3vrf("red", 10)
    r1.net.attach_iface_to_l3vrf("r1-eth0", "red")
    r1.net.add_l3vrf("blue", 20)
    r1.net.attach_iface_to_l3vrf("r1-eth1", "blue")
    r1.load_frr_config()

    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def routes_in_zebra(router):
    """A check: zebra's table of each VRF has each of its routes of ROUTES
    as a selected and installed static route."""

    def check():
        for vrf, prefixes in ROUTES.items():
            where = " vrf %s" % vrf if vrf else ""
            expected = {
                prefix: [{"protocol": "static", "selected": True, "installed": True}]
                for prefix in prefixes
            }
            differ = topotest.router_json_cmp(
                router, "show ip route%s json" % where, expected
            )
            if differ is not None:
                return "VRF %s: %s" % (vrf or "default", differ)
        return None

    return check


def staticd_connected(router):
    "A check: staticd is a client of zebra."
    output = json.loads(router.vtysh_cmd("show zebra client json"))
    return None if output.get("static") else "staticd not connected to zebra"


def test_routes_in_place(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    _, result = topotest.run_and_expect(routes_in_zebra(r1), None, count=60, wait=1)
    assert result is None, "before zebra stops: %s" % result


def test_zebra_restart(tgen):
    """zebra stops and starts: it has the routes of every VRF from staticd
    again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    kill_router_daemons(tgen, "r1", ["zebra"], save_config=False)
    error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
    assert error == "", "r1: starting zebra: %s" % error

    _, result = topotest.run_and_expect(
        lambda: staticd_connected(r1), None, count=60, wait=1
    )
    assert result is None, result

    _, result = topotest.run_and_expect(routes_in_zebra(r1), None, count=60, wait=1)
    assert result is None, "after zebra came back: %s" % result


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
