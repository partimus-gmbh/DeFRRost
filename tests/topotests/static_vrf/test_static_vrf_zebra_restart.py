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
- Two routes of red through recursive gateways, written before zebra
  stops: 203.0.113.9/32 through 198.18.0.1, which no route covers, and
  203.0.113.10/32 through 198.18.1.1, which a kernel route of red covers.
  After zebra came back the kernel route moves to the other gateway:
  staticd hears of both changes from the new zebra, red has 203.0.113.9/32
  and no longer 203.0.113.10/32.
"""

import json

import pytest
from lib import topotest
from lib.common_config import kill_router_daemons
from lib.mgmt_edit import config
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


def recursive_routes(router, present, absent):
    """A check: red's table has the route present as a selected and
    installed static route, and has no route absent."""

    def check():
        output = json.loads(router.vtysh_cmd("show ip route vrf red json"))
        if present not in output:
            return "red has no %s: %s" % (present, sorted(output))
        if not any(
            entry.get("protocol") == "static"
            and entry.get("selected")
            and entry.get("installed")
            for entry in output[present]
        ):
            return "red's %s is no installed static: %s" % (present, output[present])
        if absent in output:
            return "red still has %s: %s" % (absent, output[absent])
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


def test_recursive_routes_before(tgen):
    """Two routes of red through recursive gateways: the covered one is
    installed, the uncovered one is not."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    r1.cmd_raises("ip route add 198.18.1.0/24 via 192.0.2.2 dev r1-eth0 vrf red")
    config(
        r1,
        "configure terminal\n"
        "ip route 203.0.113.9/32 198.18.0.1 vrf red\n"
        "ip route 203.0.113.10/32 198.18.1.1 vrf red\n",
    )
    _, result = topotest.run_and_expect(
        recursive_routes(r1, "203.0.113.10/32", "203.0.113.9/32"),
        None,
        count=60,
        wait=1,
    )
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

    _, result = topotest.run_and_expect(
        recursive_routes(r1, "203.0.113.10/32", "203.0.113.9/32"),
        None,
        count=60,
        wait=1,
    )
    assert result is None, "after zebra came back: %s" % result


def test_recursive_routes_after(tgen):
    """The kernel route of red moves from the one gateway to the other
    after zebra came back: staticd hears of both changes from the new
    zebra."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    r1.cmd_raises("ip route add 198.18.0.0/24 via 192.0.2.2 dev r1-eth0 vrf red")
    r1.cmd_raises("ip route del 198.18.1.0/24 vrf red")
    _, result = topotest.run_and_expect(
        recursive_routes(r1, "203.0.113.9/32", "203.0.113.10/32"),
        None,
        count=60,
        wait=1,
    )
    assert result is None, "after the gateways changed: %s" % result


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
