#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The plain rows that change the routes r1 sends to r2, each
through every state at the group G and at its member r2
(layers_lib.steps()).

r3 (AS 65003) sends r1 203.0.113.0/24 and 198.51.100.0/24, the
latter with r2's AS 65002 in its AS_PATH. r2 (AS 65002) sends r1
its own 198.18.0.0/24.

- graceful-shutdown: r2 receives 203.0.113.0/24 with the GRACEFUL_SHUTDOWN
  community (RFC 8326) exactly while it resolves to true; no change
  touches the session.
- advertise-routes-back: r1 sends r2's own route back to r2 (r1's
  advertised routes to r2) unless it resolves to false; no change touches
  the session.
- suppress-routes-with-peer-as: r1 does not send 198.51.100.0/24 to r2
  while it resolves to true; each change of the flag resets the session
  once (one NOTIFICATION at r2), and after one that turns it off r2 counts
  the route as an AS_PATH loop again.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from layers_lib import after_change, steps, write
from neighbor_lib import (
    INSTANCE,
    R1,
    R2,
    R3,
    backend,
    bgp_set,
    commit,
    established,
    loads_ok,
    neighbor,
    peer,
    policy,
    session,
    start,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PLAIN = "203.0.113.0/24"
LOOPED = "198.51.100.0/24"
OWN = "198.18.0.0/24"
# r2 is passive: r1's connection is the only one, so no collision Cease
# from r1 adds to the NOTIFICATIONs r2 counts (peer_xfer_stats(), bgp_fsm.c).
PASSIVE = {"transport": {"passive-mode": True}}


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def received(r2, prefix):
    "The path r2 took for prefix from r1, None without one."
    reply = json.loads(r2.vtysh_cmd("show bgp ipv4 unicast %s json" % prefix))
    for path in reply.get("paths", []):
        if path.get("peer", {}).get("peerId") == R1:
            return path
    return None


def gshut_at_r2(r2, present):
    """A check: r2 has PLAIN from r1, with (present) or without the
    GRACEFUL_SHUTDOWN community."""

    def check():
        path = received(r2, PLAIN)
        if path is None:
            return "r2 has no %s from r1" % PLAIN
        communities = path.get("community", {}).get("string", "")
        if ("graceful-shutdown" in communities.split()) == present:
            return None
        return "r2's %s carries the communities %r" % (PLAIN, communities)

    return check


def advertised(r1, prefix, present):
    "A check: r1's advertised routes to r2 have prefix (present) or not."

    def check():
        cmd = "show bgp ipv4 unicast neighbors %s advertised-routes json" % R2
        reply = json.loads(r1.vtysh_cmd(cmd))
        has = prefix in reply.get("advertisedRoutes", {})
        if has == present:
            return None
        return "r1 %s %s to r2" % ("does not send" if present else "sends", prefix)

    return check


def loops(r2):
    "How many routes from r1 r2 refused for its own AS in their AS_PATH."
    return neighbor(r2, R1).get("prefixStats", {}).get("aspathLoop", 0)


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_the_routes_come(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    peer(
        r2,
        65002,
        PASSIVE,
        tree={
            "network-requires-rib-route": False,
            "address-family": {"ipv4-unicast": {"network": [{"prefix": OWN}]}},
        },
    )
    loop = {"sequence": 5, "action": "permit", "ipv4-prefix": LOOPED}
    prepend = {
        "sequence": 10,
        "action": "permit",
        "match-condition": [
            {
                "condition": "frr-route-map:ipv4-prefix-list",
                "rmap-match-condition": {"list-name": "LOOP"},
            }
        ],
        "set-action": [bgp_set("as-path-prepend", "prepend-as-path", "65002")],
    }
    policy(
        r3,
        [{"name": "OUT", "entry": [prepend, {"sequence": 20, "action": "permit"}]}],
        [{"type": "ipv4", "name": "LOOP", "entry": [loop]}],
    )
    peer(
        r3,
        65003,
        {"address-family": {"ipv4-unicast": {"export-route-map": "OUT"}}},
        tree={
            "network-requires-rib-route": False,
            "address-family": {
                "ipv4-unicast": {"network": [{"prefix": LOOPED}, {"prefix": PLAIN}]}
            },
        },
    )
    tree = dict(INSTANCE)
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree["group"] = [{"name": "G", "remote-as": 65002}]
    tree["neighbor"] = [
        {"address": R2, "group": "G"},
        {"address": R3, "remote-as": 65003},
    ]
    commit(r1, tree)
    wait_for(established(r2, R1), "r2 never reached r1")
    wait_for(established(r3, R1), "r3 never reached r1")
    wait_for(gshut_at_r2(r2, False), "r2 has no plain route from r3")
    wait_for(advertised(r1, OWN, True), "r1 does not send r2's route back")
    wait_for(advertised(r1, LOOPED, True), "r1 does not send the looped route")


def test_graceful_shutdown(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for layer, value, resolved in steps(True, False):
        before = session(r2, R1)
        write(r1, layer, "graceful-shutdown", value)
        wait_for(
            gshut_at_r2(r2, resolved is True),
            "graceful-shutdown %s at %s" % (value, layer),
        )
        after_change(r2, R1, before, False)


def test_advertise_routes_back(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for layer, value, resolved in steps(False, True):
        before = session(r2, R1)
        write(r1, layer, "advertise-routes-back", value)
        wait_for(
            advertised(r1, OWN, resolved is not False),
            "advertise-routes-back %s at %s" % (value, layer),
        )
        after_change(r2, R1, before, False)


def test_suppress_routes_with_peer_as(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    flag = False
    for layer, value, resolved in steps(True, False):
        before = session(r2, R1)
        counted = loops(r2)
        write(r1, layer, "suppress-routes-with-peer-as", value)
        now = resolved is True
        after_change(r2, R1, before, now != flag)
        wait_for(
            advertised(r1, LOOPED, not now),
            "suppress-routes-with-peer-as %s at %s" % (value, layer),
        )
        if flag and not now:

            def counts_again():
                if loops(r2) > counted:
                    return None
                return "r2 counted no loop after the reset: %s" % loops(r2)

            wait_for(counts_again, "r1 did not send the looped route again")
        flag = now
