#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A peer takes the defaults of its instance in one place
(peer_defaults_apply(), bgpd/bgpd.c), and the peer bgpd makes for an
incoming connection takes none: it takes its configured peer's values.

- Under the instance's default admin-state disable a neighbor that is enabled again and
  passive is reached from outside.
- A dynamic neighbor of a group takes the group's capability dynamic over
  the instance's default.
"""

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


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)


def test_a_passive_neighbor_is_reached_under_default_shutdown(tgen):
    """r1 shuts new neighbors down by default, enables r3 again and only
    waits for it (passive). r3 connects: the session comes up and stays."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r3 = tgen.gears["r3"]
    bgp_merge(
        r1,
        {
            "autonomous-system": 65001,
            "ebgp-requires-policy": False,
            "neighbor-defaults": {"admin-state": "disable"},
            "neighbor": [
                {
                    "address": R3,
                    "remote-as": 65003,
                    "admin-state": "enable",
                    "transport": {"passive-mode": True},
                }
            ],
        },
    )
    bgp_merge(
        r3,
        {
            "autonomous-system": 65003,
            "ebgp-requires-policy": False,
            "neighbor": [
                {"address": R1, "remote-as": 65001, "timers": {"connect-retry": 1}}
            ],
        },
    )
    wait_for(established(r1, R3), "r1 never reached r3's session")
    wait_for(established(r3, R1), "r3 never reached r1's session")

    first = neighbor(r3, R1)
    drops = first["connectionsDropped"]
    up = first["bgpTimerUpMsec"]

    def stays_up():
        now = neighbor(r3, R1)
        if now.get("bgpState") != "Established":
            return "r3's session went: %s" % now.get("bgpState")
        if now["connectionsDropped"] != drops:
            return "r3's session dropped in between"
        if now["bgpTimerUpMsec"] < up + 5000:
            return "r3's uptime %s, not yet 5 s past %s" % (now["bgpTimerUpMsec"], up)
        return None

    wait_for(stays_up, "r3's session did not stay up")


def test_a_dynamic_neighbor_takes_its_groups_capability(tgen):
    """r1 advertises the dynamic capability by default, its group DYN
    does not. r2, a dynamic neighbor of DYN, sees no dynamic capability
    in r1's OPEN."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    bgp_merge(
        r1,
        {
            "neighbor-defaults": {
                "admin-state": "enable",
                "capability": {"dynamic": True},
            },
            "group": [
                {"name": "DYN", "remote-as": 65002, "capability": {"dynamic": False}}
            ],
            "dynamic-neighbors": {"range": [{"prefix": "%s/32" % R2, "group": "DYN"}]},
        },
    )
    bgp_merge(
        r2,
        {
            "autonomous-system": 65002,
            "ebgp-requires-policy": False,
            "neighbor": [
                {"address": R1, "remote-as": 65001, "timers": {"connect-retry": 1}}
            ],
        },
    )
    wait_for(established(r2, R1), "r2 never reached r1's session")
    caps = neighbor(r2, R1).get("neighborCapabilities", {})
    assert "dynamic" not in caps, "r2 saw the dynamic capability: %s" % caps
