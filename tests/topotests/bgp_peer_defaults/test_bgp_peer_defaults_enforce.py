#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
`bgp enforce-first-as` is the default a new peer takes, the UPDATE parser
reads the peer's own flag (bgp_attr.c). A change of the instance's flag
touches no peer: no route refresh goes out, and the neighbor display
answers what the parser does for the peer.

r3 is a route server for r1 (route-server-client): its route 10.0.3.0/24
reaches r1 without r3's AS, which a peer that enforces the first AS
refuses. r2 counts the route refreshes r1 sends it.
"""

import json
import os
import sys

import pytest
from lib.mgmt_edit import config

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from peer_defaults_lib import (
    R1,
    R2,
    R3,
    established,
    loads_ok,
    neighbor,
    start,
    wait_for,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="not converted to the model yet: classic text at run time; caps and enforce_replay check classic running-config text"
    ),
]

ROUTE_OF_R3 = "10.0.3.0/24"

# The instance's flag, each line with the route r1 originates behind it.
TOGGLES = [
    ("no bgp enforce-first-as", "10.0.11.0/24"),
    ("bgp enforce-first-as", "10.0.12.0/24"),
]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def has_route(router, prefix):
    "Whether router's IPv4 unicast table holds prefix."
    reply = json.loads(router.vtysh_cmd("show bgp ipv4 unicast %s json" % prefix))
    return bool(reply.get("paths"))


def refreshes(router, address):
    "The route refreshes router received from address."
    return neighbor(router, address)["messageStats"]["routeRefreshRecv"]


def r3_route_seen(r1, r3):
    """A check: r3 advertised its route to r1 and r1 read every UPDATE r3
    sent (the counts of both ends agree)."""

    def check():
        out = r3.vtysh_cmd(
            "show bgp ipv4 unicast neighbors %s advertised-routes json" % R1
        )
        if ROUTE_OF_R3 not in json.loads(out).get("advertisedRoutes", {}):
            return "r3 has not advertised %s" % ROUTE_OF_R3
        sent = neighbor(r3, R1)["messageStats"]["updatesSent"]
        received = neighbor(r1, R3)["messageStats"]["updatesRecv"]
        if sent != received:
            return "r1 read %s of r3's %s UPDATEs" % (received, sent)
        return None

    return check


def marker_reached(r2, prefix):
    "A check: r2 has the route r1 originated last."

    def check():
        if has_route(r2, prefix):
            return None
        return "r2 has no %s" % prefix

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)


def test_the_sessions_come_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    config(
        r1,
        "configure terminal\nrouter bgp 65001\n"
        " no bgp ebgp-requires-policy\n"
        " no bgp network import-check\n"
        " bgp enforce-first-as\n"
        " neighbor %s remote-as 65002\n"
        " neighbor %s remote-as 65003\n" % (R2, R3),
    )
    config(
        r2,
        "configure terminal\nrouter bgp 65002\n"
        " no bgp ebgp-requires-policy\n"
        " no bgp network import-check\n"
        " neighbor %s remote-as 65001\n"
        " neighbor %s timers connect 1\n" % (R1, R1),
    )
    config(
        r3,
        "configure terminal\nrouter bgp 65003\n"
        " no bgp ebgp-requires-policy\n"
        " no bgp network import-check\n"
        " neighbor %s remote-as 65001\n"
        " neighbor %s timers connect 1\n"
        " address-family ipv4 unicast\n"
        "  network %s\n"
        "  neighbor %s route-server-client\n" % (R1, R1, ROUTE_OF_R3, R1),
    )
    wait_for(established(r1, R2), "r1 never reached r2")
    wait_for(established(r1, R3), "r1 never reached r3")
    wait_for(r3_route_seen(r1, r3), "r3's route never reached r1")
    assert not has_route(r1, ROUTE_OF_R3), "r1 took a route without r3's AS"
    assert neighbor(r1, R3)["enforceFirstAs"] is True


@pytest.mark.parametrize("line, marker", TOGGLES)
def test_the_instance_flag_touches_no_peer(tgen, line, marker):
    """The instance's flag changes: r2 counts no route refresh (r1's next
    UPDATE, a new route, has arrived behind anything r1 sent before), r1
    still refuses r3's route and says so."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = refreshes(r2, R1)
    config(
        r1,
        "configure terminal\nrouter bgp 65001\n"
        " %s\n"
        " address-family ipv4 unicast\n"
        "  network %s\n" % (line, marker),
    )
    wait_for(marker_reached(r2, marker), "r1's new route never reached r2")
    assert refreshes(r2, R1) == before, "r1 sent r2 a route refresh"
    assert not has_route(r1, ROUTE_OF_R3), "r1 took a route without r3's AS"
    assert neighbor(r1, R3)["enforceFirstAs"] is True, "r1's display says no"
