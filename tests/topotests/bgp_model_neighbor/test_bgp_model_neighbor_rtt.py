#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
shutdown-on-high-rtt of the model's neighbors: threshold and
count resolve each alone, the owner compares the configured values and
never the latch a trip sets, and it calls the setter only where a leaf
changed, because the setter releases the latch.

The delay is real, as in bgp_peer_defaults: netem on r2's interface
delays every packet r2 sends, so the round-trip time r1 measures lies
above the threshold of 10 ms. Both send a KEEPALIVE every second.

- The threshold of the group and the count of the neighbor: the trip
  ends the session, r2 is told the reason.
- An unrelated commit (another leaf of the neighbor) leaves it down: r2
  receives nothing more, r1's last reset stays the RTT trip.
- A change of the count releases the trip: the session comes up again.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from neighbor_lib import (
    INSTANCE,
    R1,
    R2,
    backend,
    classic_peer,
    commit,
    established,
    loads_ok,
    neighbor,
    notifications,
    start,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# PEER_DOWN_RTT_SHUTDOWN, bgpd/bgpd.h
RTT_SHUTDOWN = 35
# the text of the trip, bgp_keepalive_receive() in bgpd/bgp_packet.c
REASON = "shutdown due to high round-trip-time"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, ("r1", "r2"))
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


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_the_session_comes_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    classic_peer(r2, 65002, " neighbor %s timers 1 3\n" % R1)
    tree = dict(INSTANCE)
    tree["peer-group"] = [
        {
            "name": "G",
            "remote-as": "external",
            "timers": {"connect-retry": 1, "keepalive": 1, "holdtime": 3},
            "shutdown-on-high-rtt": {"threshold": 10},
        }
    ]
    tree["neighbor"] = [
        {"address": R2, "peer-group": "G", "shutdown-on-high-rtt": {"count": 1}}
    ]
    commit(r1, tree)
    wait_for(established(r2, R1), "r2 never reached r1")


def test_the_trip(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r2.cmd_raises("tc qdisc add dev r2-eth0 root netem delay 30ms")
    wait_for(tripped(r1), "r1 never tripped")

    def told():
        got = neighbor(r2, R1).get("lastShutdownDescription", "")
        return None if got.startswith(REASON) else "r2 was told: %r" % got

    wait_for(told, "r2 never got the reason")


def test_an_unrelated_commit_leaves_it_down(tgen):
    """connect-retry of the neighbor changes: its setter starts a session
    that is not up, which the latch suppresses; the RTT setter is not
    called. The delay is gone, so only the latch keeps the session down."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r2.cmd_raises("tc qdisc del dev r2-eth0 root")
    notes = notifications(r2, R1)
    commit(r1, {"neighbor": [{"address": R2, "timers": {"connect-retry": 2}}]})
    assert tripped(r1)() is None
    assert notifications(r2, R1) == notes, neighbor(r2, R1)


def test_a_change_of_the_count_releases_it(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(r1, {"neighbor": [{"address": R2, "shutdown-on-high-rtt": {"count": 3}}]})
    wait_for(established(r2, R1), "the change of the count did not start the session")
    wait_for(established(r1, R2), "r1's session is not up")
