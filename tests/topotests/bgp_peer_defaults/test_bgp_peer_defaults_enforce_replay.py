#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
enforce-first-as after `bgp enforce-first-as` changed: a peer keeps what
it holds, the running configuration gives it the same again after a
restart of bgpd, and a member holds what its group holds. The table:
bgpd/bgpd.h, peer_default_flag_line().

r2, r3 and r4 are route servers for r1 (route-server-client): their
routes reach r1 without their AS, which a peer that enforces the first AS
refuses. Each case makes r1's peers on both sides of a change of the
instance's default, then each of r2 to r4 originates a new route (a
fresh path after the change) and r1 takes it or refuses it (and logs
why); after write memory and a restart of r1's bgpd the new sessions
bring the same routes again, with the same result.

- default on, then off: r2 in no group and r3 of group G, both made
  under on, still enforce; r4, made under off and then a member of G,
  enforces as G does.
- default off, then on: the same made under off do not enforce, nor r4,
  made under on into G.

A member made under the other default than its
group held the opposite of its group (the copy of the group's flags
inverted it).
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from peer_defaults_lib import R1, bgp_merge, loads_ok, start

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ROUTERS = ["r1", "r2", "r3", "r4"]
OBSERVERS = ["r2", "r3", "r4"]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, ROUTERS)
    yield tgen
    tgen.stop_topology()


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen, ROUTERS)


def test_the_route_servers(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for name in OBSERVERS:
        bgp_merge(
            tgen.gears[name],
            {
                "autonomous-system": 65000 + int(name[1:]),
                "ebgp-requires-policy": False,
                "network-requires-rib-route": False,
                "neighbor": [
                    {
                        "address": R1,
                        "remote-as": 65001,
                        "timers": {"connect-retry": 1},
                        "address-family": {
                            "ipv4-unicast": {"route-server-client": True}
                        },
                    }
                ],
            },
        )


@pytest.mark.skip(
    reason="its subject is the classic default a peer takes when it is made "
    "and the running-config lines that give it again (peer_default_flag_line()): "
    "a model neighbor follows neighbor-defaults at every change, "
    "test_bgp_peer_defaults_enforce checks that"
)
@pytest.mark.parametrize("case", ["on-then-off", "off-then-on"])
def test_a_change_of_the_default(tgen, case):
    """A peer made under one default keeps it after a change of the
    default, also after a restart, and a member holds what its group
    holds."""
