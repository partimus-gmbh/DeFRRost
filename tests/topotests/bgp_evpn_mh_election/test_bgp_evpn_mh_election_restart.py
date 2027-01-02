#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Who forwards to an Ethernet segment while bgpd of its standby is away or new.
See election_lab.py for the topology.
"""

import os
import sys

import pytest
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.evpn_segment import no_segment_ok
from lib.mgmt_edit import edit_ok

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

import election_lab as lab
import recorded
from election_lab import ALL, LO, NONE, ONE, PEER, TWO

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

INSTANCES = "/frr-bgp:bgp/all-instances"
# the peer's routes come so long after those of leaf1
LATE = 10


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab.lab(request, manual_eor=True)


def standby(want_one, want_two):
    return {("leaf2", "h1"): want_one, ("leaf2", "h2"): want_two}


def graceful(leaf, on):
    if on:
        restart = {"mode": "restarter", "preserve-forwarding-state": True}
        content = {"frr-bgp:bgp": {"all-instances": {"graceful-restart": restart}}}
        edit_ok(leaf, "merge", "/frr-bgp:bgp", content)
        return
    for name in ("mode", "preserve-forwarding-state"):
        edit_ok(leaf, "remove", "%s/graceful-restart/%s" % (INSTANCES, name))


def test_no_bgpd_no_forwarder(tgen):
    """bgpd of the standby ends without graceful restart: nobody tells its zebra
    of the others any more, and it does not begin to forward beside them."""
    lab.start(tgen)
    try:
        kill_router_daemons(tgen, "leaf2", ["bgpd"], save_config=False)
        lab.stays(tgen, {("leaf2", "h1"): NONE}, "the standby without bgpd", seconds=6)
    finally:
        start_router_daemons(tgen, "leaf2", ["bgpd"])
    lab.start(tgen, limit=60)


def test_bgpd_restart_keeps_every_role(tgen):
    """bgpd of leaf2 restarts gracefully. leaf1's routes are back at once and with
    them alone leaf2 would forward, the ones of the member that does come later."""
    lab.start(tgen)
    leaf = tgen.gears["leaf2"]
    blocked = "INPUT -p tcp -s %s -j DROP" % PEER
    lab.edit_segment(tgen.gears["leaf1"], ONE, preference=10)
    graceful(leaf, True)
    try:
        topotest.expect_within(lambda: lab.sessions(tgen), None, 60, "the sessions")
        lab.announce(tgen, *lab.member(lab.recorded_route(recorded.PREFERENCE_300)))
        tgen.exabgp.end_of_rib()
        lab.opened(tgen, standby(NONE, ALL), "the peer forwards", 30)
        kill_router_daemons(tgen, "leaf2", ["bgpd"], save_config=False)
        lab.run(leaf, "iptables -I " + blocked)
        try:
            start_router_daemons(tgen, "leaf2", ["bgpd"])
            topotest.expect_within(
                lambda: lab.has_es_route(leaf, LO["leaf1"]),
                None,
                60,
                "the route of leaf1",
            )
            assert lab.has_es_route(
                leaf, lab.SROS1
            ), "the route of the peer is there too"
            lab.stays(
                tgen, standby(NONE, ALL), "the peer is not back yet", seconds=LATE
            )
        finally:
            lab.run(leaf, "iptables -D " + blocked)
        topotest.expect_within(
            lambda: lab.has_es_route(leaf, lab.SROS1), None, 60, "the route of the peer"
        )
        tgen.exabgp.end_of_rib()
        lab.stays(tgen, standby(NONE, ALL), "all routes are back", seconds=8)
    finally:
        graceful(leaf, False)
        lab.start(tgen, limit=60)


def test_a_segment_during_a_restart(tgen):
    """bgpd of leaf2 restarts gracefully and the peer's routes are late. Meanwhile a
    second port gets a segment: zebra holds no word for it, so it is served without
    the others that are awaited, and the role of the first one does not move."""
    lab.start(tgen)
    leaf = tgen.gears["leaf2"]
    blocked = "INPUT -p tcp -s %s -j DROP" % PEER
    lab.edit_segment(tgen.gears["leaf1"], ONE, preference=10)
    no_segment_ok(leaf, TWO.port)
    graceful(leaf, True)
    try:
        topotest.expect_within(lambda: lab.sessions(tgen), None, 60, "the sessions")
        lab.announce(tgen, *lab.member(lab.recorded_route(recorded.PREFERENCE_300)))
        tgen.exabgp.end_of_rib()
        lab.opened(tgen, {("leaf2", "h1"): NONE}, "the peer forwards", 30)
        kill_router_daemons(tgen, "leaf2", ["bgpd"], save_config=False)
        lab.run(leaf, "iptables -I " + blocked)
        try:
            start_router_daemons(tgen, "leaf2", ["bgpd"])
            topotest.expect_within(
                lambda: lab.has_es_route(leaf, LO["leaf1"]),
                None,
                60,
                "the route of leaf1",
            )
            lab.edit_segment(leaf, TWO)
            lab.opened(tgen, standby(NONE, ALL), "the new segment", lab.START)
            election = lab.bgp_segment(leaf, ONE).get("election", {})
            assert election.get("tableWaits"), "the restart is over: %s" % election
            lab.stays(tgen, standby(NONE, ALL), "the peer is not back yet")
        finally:
            lab.run(leaf, "iptables -D " + blocked)
        topotest.expect_within(
            lambda: lab.has_es_route(leaf, lab.SROS1), None, 60, "the route of the peer"
        )
        tgen.exabgp.end_of_rib()
        lab.stays(tgen, standby(NONE, ALL), "all routes are back", seconds=8)
    finally:
        graceful(leaf, False)
        lab.start(tgen, limit=60)
