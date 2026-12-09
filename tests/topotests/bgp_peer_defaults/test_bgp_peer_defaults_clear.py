#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
`clear bgp X` ends a prefix overflow also while the instance is shut
down (bgp shutdown), and starts no session the shutdown suppresses: the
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
from lib.mgmt_edit import config

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from peer_defaults_lib import R1, R2, established, loads_ok, neighbor, start, wait_for

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="not converted to the model yet: classic text at run time; caps and enforce_replay check classic running-config text"
    ),
]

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
    config(
        r2,
        "configure terminal\nrouter bgp 65002\n"
        " no bgp ebgp-requires-policy\n"
        " no bgp network import-check\n"
        " neighbor %s remote-as 65001\n"
        " neighbor %s timers connect 1\n"
        " address-family ipv4 unicast\n"
        "  network 10.0.21.0/24\n"
        "  network 10.0.22.0/24\n" % (R1, R1),
    )
    config(
        r1,
        "configure terminal\nrouter bgp 65001\n"
        " no bgp ebgp-requires-policy\n"
        " neighbor %s remote-as 65002\n"
        " neighbor %s timers connect 1\n"
        " address-family ipv4 unicast\n"
        "  neighbor %s maximum-prefix 1\n" % (R2, R2, R2),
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
    config(r1, "configure terminal\nrouter bgp 65001\n bgp shutdown\n")
    at = len(log_since(r1, 0))
    r1.vtysh_cmd("clear bgp %s" % R2)
    assert "prefixesConfigExceedMax" not in neighbor(
        r1, R2
    ), "the clear left the overflow"
    config(
        r2,
        "configure terminal\nrouter bgp 65002\n"
        " address-family ipv4 unicast\n"
        "  no network 10.0.22.0/24\n",
    )
    config(r1, "configure terminal\nrouter bgp 65001\n no bgp shutdown\n")
    wait_for(established(r2, R1), "the session never came up")
    assert FAILED_START not in log_since(r1, at), "r1 started a suppressed session"
