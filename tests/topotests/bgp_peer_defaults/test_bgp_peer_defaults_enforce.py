#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The instance's enforce-first-as (neighbor-defaults) is what a neighbor
that sets none holds, the UPDATE parser reads the peer's own flag
(bgp_attr.c). A change of the instance's value sends no route refresh,
the neighbor display answers it, and the parser does what the display
says for the next route of the peer.

r3 is a route server for r1 (route-server-client): its routes reach r1
without r3's AS, which a peer that enforces the first AS refuses. r2
counts the route refreshes r1 sends it.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from peer_defaults_lib import (
    R1,
    R2,
    R3,
    bgp_merge,
    established,
    loads_ok,
    neighbor,
    start,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ROUTE_OF_R3 = "10.0.3.0/24"

# The instance's value, the route r1 originates behind it and the route r3
# originates after it.
TOGGLES = [
    (False, "10.0.11.0/24", "10.0.31.0/24"),
    (True, "10.0.12.0/24", "10.0.32.0/24"),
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


def r3_route_seen(r1, r3, prefix=ROUTE_OF_R3):
    """A check: r3 advertised prefix to r1 and r1 read every UPDATE r3
    sent (the counts of both ends agree)."""

    def check():
        out = r3.vtysh_cmd(
            "show bgp ipv4 unicast neighbors %s advertised-routes json" % R1
        )
        if prefix not in json.loads(out).get("advertisedRoutes", {}):
            return "r3 has not advertised %s" % prefix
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
    bgp_merge(
        r1,
        {
            "autonomous-system": 65001,
            "ebgp-requires-policy": False,
            "network-requires-rib-route": False,
            "neighbor-defaults": {"enforce-first-as": True},
            "neighbor": [
                {"address": R2, "remote-as": 65002},
                {"address": R3, "remote-as": 65003},
            ],
        },
    )
    bgp_merge(
        r2,
        {
            "autonomous-system": 65002,
            "ebgp-requires-policy": False,
            "network-requires-rib-route": False,
            "neighbor": [
                {"address": R1, "remote-as": 65001, "timers": {"connect-retry": 1}}
            ],
        },
    )
    bgp_merge(
        r3,
        {
            "autonomous-system": 65003,
            "ebgp-requires-policy": False,
            "network-requires-rib-route": False,
            "neighbor": [
                {
                    "address": R1,
                    "remote-as": 65001,
                    "timers": {"connect-retry": 1},
                    "address-family": {"ipv4-unicast": {"route-server-client": True}},
                }
            ],
            "address-family": {"ipv4-unicast": {"network": [{"prefix": ROUTE_OF_R3}]}},
        },
    )
    wait_for(established(r1, R2), "r1 never reached r2")
    wait_for(established(r1, R3), "r1 never reached r3")
    wait_for(r3_route_seen(r1, r3), "r3's route never reached r1")
    assert not has_route(r1, ROUTE_OF_R3), "r1 took a route without r3's AS"
    assert neighbor(r1, R3)["enforceFirstAs"] is True


def network(router, prefix):
    "router originates prefix."
    bgp_merge(
        router,
        {"address-family": {"ipv4-unicast": {"network": [{"prefix": prefix}]}}},
    )


@pytest.mark.parametrize("enforce, marker, route_of_r3", TOGGLES)
def test_the_instance_value_reaches_the_peer(tgen, enforce, marker, route_of_r3):
    """The instance's value changes: r2 counts no route refresh (r1's next
    UPDATE, a new route, has arrived behind anything r1 sent before), r1's
    display of r3 answers the new value, r1 still holds no route r3 sent
    before, and r3's next route is taken or refused as the display says."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    before = refreshes(r2, R1)
    bgp_merge(r1, {"neighbor-defaults": {"enforce-first-as": enforce}})
    network(r1, marker)
    wait_for(marker_reached(r2, marker), "r1's new route never reached r2")
    assert refreshes(r2, R1) == before, "r1 sent r2 a route refresh"
    assert not has_route(r1, ROUTE_OF_R3), "r1 took r3's earlier route"
    assert neighbor(r1, R3)["enforceFirstAs"] is enforce, "r1's display"
    network(r3, route_of_r3)
    wait_for(r3_route_seen(r1, r3, route_of_r3), "r3's new route never reached r1")
    assert has_route(r1, route_of_r3) is not enforce, "r1's parser on %s" % (
        route_of_r3
    )
