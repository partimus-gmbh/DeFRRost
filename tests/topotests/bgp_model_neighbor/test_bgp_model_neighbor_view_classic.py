#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The addresses of the default VRF in a classic bgpd (both modes):
r2 runs the base instance (AS 65002) and the view v1 (AS 65020), r3 peers
with r2 by remote-as external; both classic, r2 with debug bgp
neighbor-events, each with an IPv6 address beside the IPv4 one
(frr-dual-stack.conf, identity_lib.start_dual_stack()).

- A passive neighbor of the view beside the base instance: r3's
  connection is the view's (r3 talks to AS 65020).
- The same address as a neighbor of the base instance as well is refused,
  by remote-as and by a peer-group: the base instance and the views share
  one listening socket and one TCP MD5 key per address.
- The view without the base instance, and a connection from an address
  that no instance has: r2 turns it away and logs so.
"""

import json
import os
import sys

import pytest
from lib.mgmt_edit import config_refused

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from identity_lib import start_dual_stack
from neighbor_lib import (
    R2,
    R3,
    classic,
    established,
    loads_ok,
    log_length,
    log_since,
    neighbor,
    wait_for,
)
from view_lib import talks_to

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(reason="its subject is a classic bgpd: a classic peer"),
]

BASE_AS = 65002
VIEW_AS = 65020
R2_V6 = "2001:db8::2"
R3_V6 = "2001:db8::3"

# bgp_cfg_error_text(), bgpd/bgp_cfg.c
OTHER_INSTANCE = (
    "% The address is a neighbor of another BGP instance of the default VRF: "
    "the base instance and its views share the listening socket, an address "
    "there is a neighbor of one of them"
)
# bgp_accept(), bgpd/bgp_network.c, with debug bgp neighbor-events
REJECTED = "%s connection rejected(no base instance:0:" % R3_V6


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start_dual_stack(request, ("r2", "r3"), classic=("r2", "r3"))
    yield tgen
    tgen.stop_topology()


def view_neighbor(router, address):
    "r2's view v1 about one neighbor, {} if none."
    out = router.vtysh_cmd("show bgp view v1 neighbors %s json" % address)
    return json.loads(out or "{}").get(address, {})


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)


def test_a_passive_view_neighbor_beside_the_base_instance(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2, r3 = tgen.gears["r2"], tgen.gears["r3"]
    classic(
        r2,
        "router bgp %s\n"
        " no bgp ebgp-requires-policy\n"
        "exit\n"
        "router bgp %s view v1\n"
        " no bgp ebgp-requires-policy\n"
        " neighbor %s remote-as external\n"
        " neighbor %s passive\n" % (BASE_AS, VIEW_AS, R3, R3),
    )
    classic(
        r3,
        "router bgp 65003\n"
        " no bgp ebgp-requires-policy\n"
        " neighbor %s remote-as external\n"
        " neighbor %s timers connect 1\n" % (R2, R2),
    )
    wait_for(talks_to(r3, R2, VIEW_AS), "r2 did not take r3's connection", count=90)


def test_the_address_in_the_base_instance_too_is_refused(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2, r3 = tgen.gears["r2"], tgen.gears["r3"]
    config_refused(
        r2,
        [
            ("", "configure terminal"),
            ("(config)", "router bgp %s" % BASE_AS),
            ("(config-router)", "neighbor %s remote-as external" % R3),
        ],
        OTHER_INSTANCE,
    )
    config_refused(
        r2,
        [
            ("", "configure terminal"),
            ("(config)", "router bgp %s" % BASE_AS),
            ("(config-router)", "neighbor P peer-group"),
            ("(config-router)", "neighbor P remote-as external"),
            ("(config-router)", "neighbor %s peer-group P" % R3),
        ],
        OTHER_INSTANCE,
    )
    assert neighbor(r2, R3) == {}, "r2's base instance runs %s" % R3
    wait_for(established(r3, R2), "r3's session to the view went")


def test_a_view_without_the_base_instance_turns_a_stranger_away(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2, r3 = tgen.gears["r2"], tgen.gears["r3"]
    classic(r2, "no router bgp %s\n" % BASE_AS)
    at = log_length(r2)
    classic(
        r3,
        "router bgp 65003\n"
        " neighbor %s remote-as external\n"
        " neighbor %s timers connect 1\n" % (R2_V6, R2_V6),
    )

    def rejected():
        if any(REJECTED in line for line in log_since(r2, at)):
            return None
        return "r2 logged no rejection of %s" % R3_V6

    wait_for(rejected, "r2 did not turn r3's IPv6 connection away")
    wait_for(established(r3, R2), "r3's session to the view went")
    assert view_neighbor(r2, R3).get("bgpState") == "Established", view_neighbor(r2, R3)
