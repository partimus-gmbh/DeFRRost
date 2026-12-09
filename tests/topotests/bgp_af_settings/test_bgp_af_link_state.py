# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The registration of bgpd with zebra's link-state database is wanted while
a neighbor is active in link-state.

r1 runs IS-IS with r2 and exports its TED (mpls-te export); bgpd on r1 has
the neighbor 10.0.8.2 active in link-state (no session: r2 runs no bgpd).
The routes of r1's link-state table come from the TED, so they show
whether bgpd is registered.

- r1 starts without zebra and isisd: the activation's registration fails.
  When both start, bgpd registers without a commit and its link-state
  table fills.
- The neighbor deleted, the last one of link-state: the routes are
  withdrawn (the registration is taken back).
- The neighbor made and activated again: the routes come back.
"""

import os
import sys

import pytest
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from af_settings_lib import vtysh_json, wait_for

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.isisd,
    pytest.mark.skip(
        reason="not converted to the model yet: classic BGP files and run-time text; most checks pin running-config blocks"
    ),
]


@pytest.fixture(scope="module")
def tgen(request):
    "r1 and r2 on one switch; r1 starts without zebra and isisd."
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "link_state", name, "frr.conf"))
    tgen.gears["r1"].disableDaemons(["zebra", "isisd"])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def ls_routes(tgen):
    "The number of routes of r1's link-state table."
    table = vtysh_json(tgen.gears["r1"], "show bgp link-state link-state json")
    return len(table.get("routes", {}))


def has_routes(tgen, want):
    "A check: r1's link-state table has routes (want True) or none."

    def check():
        count = ls_routes(tgen)
        if (count > 0) != want:
            return "%d routes in r1's link-state table" % count
        return None

    return check


def test_registered_when_zebra_comes(tgen):
    """No routes while zebra is away; zebra and isisd started, the table
    fills with no commit."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert ls_routes(tgen) == 0, "routes without zebra"

    r1.enableDaemons(["zebra", "isisd"])
    r1.startDaemons(["zebra", "isisd"])
    wait_for(has_routes(tgen, True), "the TED in link-state", count=120)


def test_last_neighbor_deleted(tgen):
    "The only neighbor of link-state deleted: the routes are withdrawn."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    tgen.gears["r1"].vtysh_cmd(
        "configure terminal\nrouter bgp 65001\nno neighbor 10.0.8.2\n"
    )
    wait_for(has_routes(tgen, False), "the routes after the neighbor's deletion")


def test_neighbor_activated_again(tgen):
    "The neighbor made and activated again: the routes come back."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    tgen.gears["r1"].vtysh_cmd(
        "configure terminal\nrouter bgp 65001\nneighbor 10.0.8.2 remote-as 65002\n"
        "address-family link-state\nneighbor 10.0.8.2 activate\n"
    )
    wait_for(has_routes(tgen, True), "the TED after the activation", count=120)
