#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
`clear bgp X` ends a prefix overflow also while the instance is shut
down (its admin-state disable), and starts no session the shutdown suppresses: the
release of the overflow starts the session only where nothing else
suppresses its start (peer_maximum_prefix_clear_overflow(), as the
release of the RTT latch).

r1 takes at most one prefix from r2, r2 sends two: r1 ends the session
(overflow). r1 shuts its instance down, clears r2, r2 withdraws one
prefix, r1 starts its instance again: the session comes up.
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
    bgp_merge,
    bgp_remove,
    established,
    loads_ok,
    neighbor,
    start,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# bgp_event_update(), bgpd/bgp_fsm.c
FAILED_START = "Failure handling event BGP_Start"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def log_since(router, at):
    "router's bgpd log from the length at on."
    return router.run("cat %s/bgpd.log" % router.gearlogdir)[at:]


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)


def test_the_overflow(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    bgp_merge(
        r2,
        {
            "autonomous-system": 65002,
            "ebgp-requires-policy": False,
            "network-requires-rib-route": False,
            "neighbor": [
                {"address": R1, "remote-as": 65001, "timers": {"connect-retry": 1}}
            ],
            "address-family": {
                "ipv4-unicast": {
                    "network": [{"prefix": "10.0.21.0/24"}, {"prefix": "10.0.22.0/24"}]
                }
            },
        },
    )
    bgp_merge(
        r1,
        {
            "autonomous-system": 65001,
            "ebgp-requires-policy": False,
            "neighbor": [
                {
                    "address": R2,
                    "remote-as": 65002,
                    "timers": {"connect-retry": 1},
                    "address-family": {
                        "ipv4-unicast": {"prefix-limit": {"maximum": 1}}
                    },
                }
            ],
        },
    )

    def overflowed():
        got = neighbor(r1, R2)
        if got.get("prefixesConfigExceedMax") and got.get("bgpState") != "Established":
            return None
        return "r1's session to r2: %s" % got.get("bgpState")

    wait_for(overflowed, "r1 never ended the session for the overflow")


def test_a_clear_while_the_instance_is_shut_down(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    bgp_merge(r1, {"admin-state": "disable"})
    at = len(log_since(r1, 0))
    r1.vtysh_cmd("clear bgp %s" % R2)
    assert "prefixesConfigExceedMax" not in neighbor(
        r1, R2
    ), "the clear left the overflow"
    bgp_remove(r2, "/address-family/ipv4-unicast/network[prefix='10.0.22.0/24']")
    bgp_merge(r1, {"admin-state": "enable"})
    wait_for(established(r2, R1), "the session never came up")
    assert FAILED_START not in log_since(r1, at), "r1 started a suppressed session"
