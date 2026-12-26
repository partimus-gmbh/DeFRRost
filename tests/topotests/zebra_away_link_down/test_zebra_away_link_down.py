#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A link that loses its carrier while no zebra runs. The next zebra names the interface
to the daemons as it is, and each has to do what it does at a link that goes down.

r1 and r2 are on one link, with a session of bgpd and a neighbor of ospfd over it.
Hold time and dead interval are ten minutes: only the link can end the two sooner.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.ospfd]

LIMIT = 30


@pytest.fixture(scope="module")
def r1(request):
    def topology(tgen):
        tgen.add_link(tgen.add_router("r1"), tgen.add_router("r2"))

    tgen = Topogen(topology, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config(extra_daemons=[("bgpd", "--model"), "ospfd"])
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


def link_operative(r1):
    out = r1.vtysh_cmd("show interface r1-eth0 json", isjson=True)
    return out.get("r1-eth0", {}).get("operationalStatus") == "up"


@pytest.fixture
def linked(r1):
    "The link is up, with the session and the neighbor over it."
    r1.peer_link_enable("r1-eth0", True)
    for up in (link_operative, session_up, neighbor_up):
        _, result = topotest.run_and_expect(lambda f=up: f(r1), True, 120, 1)
        assert result, "not there at the start: %s" % up.__name__
    return r1


def runs(r1):
    "zebra runs and tells of the link."
    r1.peer_link_enable("r1-eth0", False)


def is_away(r1):
    r1.killDaemons(["zebra"])
    r1.peer_link_enable("r1-eth0", False)
    r1.startDaemons(["zebra"])


@pytest.mark.parametrize("zebra", [runs, is_away])
@pytest.mark.parametrize("up", [session_up, neighbor_up])
def test_link_goes_down(linked, up, zebra):
    zebra(linked)
    topotest.expect_within(lambda: link_operative(linked), False, 60, "zebra sees it")
    topotest.expect_within(lambda: up(linked), False, LIMIT, "%s ends" % up.__name__)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
