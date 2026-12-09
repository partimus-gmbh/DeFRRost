#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The trip of `neighbor X shutdown rtt` is a latch of the session, no
configuration (PEER_STATUS_RTT_SHUTDOWN, peer_rtt_shutdown_trip()): r1
ends the session with a Cease that carries the reason, the running
configuration shows no shutdown the operator did not write, a change of
another setting leaves the session down, and `clear bgp` starts it again.

The delay is real: netem on r2's interface delays every packet r2 sends,
so the round-trip time r1 measures on the session lies above the
threshold. r1 and r2 send a KEEPALIVE every second (timers 1 3).
"""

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
    established,
    loads_ok,
    neighbor,
    running_lines,
    start,
    wait_for,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="not converted to the model yet: classic text at run time; caps and enforce_replay check classic running-config text"
    ),
]

# PEER_DOWN_RTT_SHUTDOWN, bgpd/bgpd.h
RTT_SHUTDOWN = 35
# the text of the trip, bgp_keepalive_receive() in bgpd/bgp_packet.c
REASON = "shutdown due to high round-trip-time"
RTT_LINE = " neighbor %s shutdown rtt 10 count 1" % R2


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def shutdown_lines(router):
    "The lines of router's running configuration that shut r2 down."
    prefix = " neighbor %s shutdown" % R2
    return [
        line
        for line in running_lines(router)
        if line.startswith(prefix) and line != RTT_LINE
    ]


def tripped(r1):
    "A check: r1's session to r2 is down by the RTT trip."

    def check():
        got = neighbor(r1, R2)
        if got.get("bgpState") == "Established":
            return "r1's session to r2 is still up"
        if got.get("lastResetCode") != RTT_SHUTDOWN:
            return "r1's last reset is %s" % got.get("lastResetCode")
        return None

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)


def test_the_session_comes_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    config(
        r2,
        "configure terminal\nrouter bgp 65002\n"
        " no bgp ebgp-requires-policy\n"
        " neighbor %s remote-as 65001\n"
        " neighbor %s timers 1 3\n"
        " neighbor %s timers connect 1\n" % (R1, R1, R1),
    )
    config(
        r1,
        "configure terminal\nrouter bgp 65001\n"
        " no bgp ebgp-requires-policy\n"
        " neighbor %s remote-as 65002\n"
        " neighbor %s timers 1 3\n"
        " neighbor %s timers connect 1\n"
        "%s\n" % (R2, R2, R2, RTT_LINE),
    )
    wait_for(established(r1, R2), "r1 never reached r2")
    assert RTT_LINE in running_lines(r1)


def test_the_trip_writes_no_configuration(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r2.cmd_raises("tc qdisc add dev r2-eth0 root netem delay 30ms")
    wait_for(tripped(r1), "r1 never tripped")
    assert shutdown_lines(r1) == []
    assert RTT_LINE in running_lines(r1)

    def told():
        got = neighbor(r2, R1).get("lastShutdownDescription", "")
        return None if got.startswith(REASON) else "r2 was told: %r" % got

    wait_for(told, "r2 never got the reason")


def test_another_change_leaves_it_down(tgen):
    """A change that starts the session anew (timers connect stops and
    starts it) meets the latch: still down, still no shutdown line."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    config(
        r1,
        "configure terminal\nrouter bgp 65001\n" " neighbor %s timers connect 2\n" % R2,
    )
    assert tripped(r1)() is None
    assert shutdown_lines(r1) == []


def test_clear_starts_it_again(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r2.cmd_raises("tc qdisc del dev r2-eth0 root")
    r1.vtysh_cmd("clear bgp %s" % R2)
    wait_for(established(r1, R2), "clear bgp never started the session")
    assert shutdown_lines(r1) == []
