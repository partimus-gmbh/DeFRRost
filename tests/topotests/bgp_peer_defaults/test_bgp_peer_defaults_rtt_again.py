#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A trip of `neighbor X shutdown rtt` ends at a change of that setting, not
when the same setting is given again (bgp_neighbor_shutdown_rtt_set()).

As test_bgp_peer_defaults_rtt.py: netem on r2's interface delays every
packet r2 sends above r1's threshold, r1 and r2 send a KEEPALIVE every
second. r2 tries to connect every second: a session r1 starts or accepts
counts at r2.
"""

import os
import sys
import time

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
RTT_LINE = " neighbor %s shutdown rtt 10 count 1" % R2
CHANGED_LINE = " neighbor %s shutdown rtt 10 count 2" % R2
# how long r1 has to stay down: a release starts the session within a few
# seconds (r1 starts at once, r2 connects every second)
DOWN_SECONDS = 10


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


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


def sessions_at_r2(r2):
    "The sessions r2 has had with r1."
    return neighbor(r2, R1).get("connectionsEstablished", 0)


def stays_down(r1, r2, before):
    """A check: for DOWN_SECONDS from now r2 has no session more than
    before and r1 stays down by the trip."""
    until = time.monotonic() + DOWN_SECONDS

    def check():
        if sessions_at_r2(r2) != before:
            return "r2 had a new session with r1"
        result = tripped(r1)()
        if result is not None:
            return result
        if time.monotonic() < until:
            return "not yet %s seconds" % DOWN_SECONDS
        return None

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)


def test_the_session_trips(tgen):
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
    r2.cmd_raises("tc qdisc add dev r2-eth0 root netem delay 30ms")
    wait_for(tripped(r1), "r1 never tripped")


def test_the_same_setting_leaves_it_down(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = sessions_at_r2(r2)
    config(r1, "configure terminal\nrouter bgp 65001\n%s\n" % RTT_LINE)
    wait_for(stays_down(r1, r2, before), "the same setting started the session")


def test_a_changed_setting_starts_it(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = sessions_at_r2(r2)
    config(r1, "configure terminal\nrouter bgp 65001\n%s\n" % CHANGED_LINE)

    def started():
        got = sessions_at_r2(r2)
        return None if got > before else "r2 had %s sessions, as before" % got

    wait_for(started, "the changed setting did not start the session")
    r2.cmd_raises("tc qdisc del dev r2-eth0 root")
