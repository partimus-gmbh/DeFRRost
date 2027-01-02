#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A link that loses its carrier while no zebra runs, or gets it back. The next zebra names
the interface to the daemons as it is, and each has to do what it does at a link that goes
down or comes up.

r1 and r2 are on one link, with a session of bgpd and a neighbor each of ospfd and isisd
over it. Their hold times are eight minutes and more: only the link can end them sooner.
staticd has a route out of the interface, which it takes back when the link goes down.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.isisd,
    pytest.mark.ospfd,
    pytest.mark.staticd,
]

LIMIT = 30


@pytest.fixture(scope="module")
def r1(request):
    def topology(tgen):
        tgen.add_link(tgen.add_router("r1"), tgen.add_router("r2"))

    tgen = Topogen(topology, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config(
            extra_daemons=[("bgpd", "--model"), "isisd", "ospfd", "staticd"]
        )
    tgen.start_router()
    yield tgen.gears["r1"]
    tgen.stop_topology()


def session_up(r1):
    out = r1.vtysh_cmd("show bgp ipv4 unicast summary json", isjson=True)
    return out.get("peers", {}).get("10.1.0.2", {}).get("state") == "Established"


def neighbor_up(r1):
    out = r1.vtysh_cmd("show ip ospf neighbor json", isjson=True)
    found = out.get("neighbors", {}).get("10.1.0.2", [])
    return any(n.get("nbrState", "").startswith("Full") for n in found)


def adjacency_up(r1):
    out = r1.vtysh_cmd("show isis neighbor json", isjson=True)
    return any(
        circuit.get("state") == "Up"
        for area in out.get("areas", [])
        for circuit in area.get("circuits", [])
    )


def route_out(r1):
    "staticd has the interface for its route: it takes the index back at a down."
    out = r1.vtysh_cmd("show static routes json", isjson=True)
    return any(
        nexthop.get("interfaceIndex", 0) > 0
        for route in out.get("default", {}).get("routes", [])
        if route["prefix"] == "203.0.113.1/32"
        for path in route["paths"]
        for nexthop in path["nexthops"]
    )


ALL = [session_up, neighbor_up, adjacency_up, route_out]


def link_operative(r1):
    out = r1.vtysh_cmd("show interface r1-eth0 json", isjson=True)
    return out.get("r1-eth0", {}).get("operationalStatus") == "up"


@pytest.fixture
def linked(r1):
    "The link is up, with all that runs over it."
    r1.peer_link_enable("r1-eth0", True)
    for up in [link_operative] + ALL:
        _, result = topotest.run_and_expect(lambda f=up: f(r1), True, 120, 1)
        assert result, "not there at the start: %s" % up.__name__
    return r1


def runs(r1, enable):
    "zebra runs and tells of the link."
    r1.peer_link_enable("r1-eth0", enable)


def is_away(r1, enable):
    r1.killDaemons(["zebra"])
    r1.peer_link_enable("r1-eth0", enable)
    r1.startDaemons(["zebra"])


@pytest.mark.parametrize("zebra", [runs, is_away])
@pytest.mark.parametrize("up", ALL)
def test_link_goes_down(linked, up, zebra):
    zebra(linked, False)
    topotest.expect_within(lambda: link_operative(linked), False, 60, "zebra sees it")
    topotest.expect_within(lambda: up(linked), False, LIMIT, "%s ends" % up.__name__)


@pytest.mark.parametrize("zebra", [runs, is_away])
def test_link_comes_up(linked, zebra):
    runs(linked, False)
    for up in ALL:
        topotest.expect_within(lambda f=up: f(linked), False, LIMIT, up.__name__)
    zebra(linked, True)
    for up in [link_operative] + ALL:
        topotest.expect_within(lambda f=up: f(linked), True, 60, up.__name__)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
