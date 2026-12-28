#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A route that ospfd redistributes loses its place to a route of another
protocol, and the kernel does not take that one. What ospfd tells its
neighbors follows the first route all the same: it stays while the kernel
forwards by it, and it ends when its protocol withdraws it.

    r1 ---- r2

r1's sharpd has a route to PREFIX, which ospfd redistributes and r2 learns.
The static route to it is better. Its gateway is the broadcast address of the
link: zebra finds it on the link, the kernel refuses it as a gateway.
"""

import json
import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.ospfd, pytest.mark.sharpd, pytest.mark.staticd]

ADDRESS = "192.0.2.1"
PREFIX = ADDRESS + "/32"
# what the kernel calls a route of sharpd (RTPROT_SHARP)
SHARP = "194"

STATIC = "/frr-vrf:vrf[name='default']/frr-static:static-routes"
ROUTE = STATIC + "/route[prefix='%s']" % PREFIX

# OSPF tells of a change within about 5 s: the least time between two versions
# of an LSA and the wait before the routes are computed
SOON = 20


def build_topo(tgen):
    r1 = tgen.add_router("r1")
    r2 = tgen.add_router("r2")
    tgen.add_link(r1, r2)


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, name, "frr.conf"),
            [
                (TopoRouter.RD_ZEBRA, None),
                (TopoRouter.RD_MGMTD, None),
                (TopoRouter.RD_OSPF, None),
                (TopoRouter.RD_SHARP, None),
                (TopoRouter.RD_STATIC, None),
            ],
        )
    tgen.start_router()


def teardown_module():
    get_topogen().stop_topology()


@pytest.fixture(name="routers", autouse=True)
def fixture_routers():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears["r1"], tgen.gears["r2"]


def entries(router):
    "The routes of router to PREFIX, by their protocol"
    routes = json.loads(router.vtysh_cmd("show ip route %s json" % PREFIX))
    return {entry["protocol"]: entry for entry in routes.get(PREFIX, [])}


def learned(r2):
    "r2 has PREFIX from r1"
    return entries(r2).get("ospf", {}).get("installed", False)


def kernel_protocol(r1):
    "The protocol of the kernel's route to PREFIX, None without one"
    routes = json.loads(r1.cmd("ip -j route show %s" % PREFIX) or "[]")
    return routes[0].get("protocol") if routes else None


def sharp_comes(r1, r2):
    r1.vtysh_cmd("sharp install routes %s nexthop 10.0.1.3 1" % ADDRESS, raises=True)
    topotest.expect_within(lambda: learned(r2), True, 40, "r2 learns the route")
    assert kernel_protocol(r1) == SHARP


def refused_comes(r1):
    "The static route has the place of the other one, and the kernel refuses it"
    route = {"prefix": PREFIX, "gateway": [{"address": "10.0.1.255"}]}
    edit_ok(r1, "merge", STATIC, {"frr-static:static-routes": {"route": [route]}})

    def state():
        static = entries(r1).get("static", {})
        return static.get("selected"), static.get("installed"), static.get("failed")

    topotest.expect_within(state, (True, None, True), SOON, "the kernel refuses it")
    assert kernel_protocol(r1) == SHARP


def test_the_first_route_goes_behind_a_refusal(routers):
    "r2 loses the route when r1's sharpd withdraws it, the refused one is no reason to keep it"
    r1, r2 = routers
    sharp_comes(r1, r2)
    refused_comes(r1)
    r1.vtysh_cmd("sharp remove routes %s 1" % ADDRESS, raises=True)
    topotest.expect_within(
        lambda: "sharp" in entries(r1), False, SOON, "r1 lets go of the first route"
    )
    topotest.expect_within(lambda: learned(r2), False, SOON, "r2 loses the route")


def test_the_first_route_stays_with_a_refusal(routers):
    "The kernel forwards by the first route still, so r2 keeps it"
    r1, r2 = routers
    edit_ok(r1, "remove", ROUTE)
    topotest.expect_within(lambda: entries(r1), {}, SOON, "r1 has no route")
    sharp_comes(r1, r2)
    refused_comes(r1)
    # longer than r2 takes to lose a route that r1 withdraws
    end = time.monotonic() + SOON
    while time.monotonic() < end:
        assert learned(r2), "r2 lost a route that r1 forwards by"
        time.sleep(1)


def test_the_first_route_takes_its_place_again(routers):
    "The refused route goes, and the first one is there as before"
    r1, r2 = routers
    edit_ok(r1, "remove", ROUTE)
    topotest.expect_within(
        lambda: entries(r1).get("sharp", {}).get("installed"),
        True,
        SOON,
        "sharp is back",
    )
    assert kernel_protocol(r1) == SHARP
    assert learned(r2)
    r1.vtysh_cmd("sharp remove routes %s 1" % ADDRESS, raises=True)
    topotest.expect_within(lambda: learned(r2), False, SOON, "r2 loses the route")


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
