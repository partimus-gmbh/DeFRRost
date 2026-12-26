#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What a node says of a segment behind the restart of its bgpd, in which order. The
others count it for an EVI by its Ethernet A-D routes, and keep those of before only
until its End-of-RIB. See election_lab.py for the topology.
"""

import os
import sys
import time

import pytest
from lib import evpn_wire as wire
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.mgmt_edit import edit_ok

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../bgp_evpn_gr_complete"))

import election_lab as lab
from election_lab import LO, ONE, TWO, VLANS
from gr_complete_lib import RELAY, Relay, zapi_commands

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

INSTANCES = "/frr-bgp:bgp/all-instances"
# zebra's replay: the bridge domains, the segments and their EVIs, the end, the echo
REPLAY = (
    "ZEBRA_VNI_ADD",
    "ZEBRA_LOCAL_ES_ADD",
    "ZEBRA_LOCAL_ES_EVI_ADD",
    "ZEBRA_MACIP_ADD",
    "ZEBRA_EVPN_REPLAY_DONE",
    "ZEBRA_EVPN_REPLAY_SYNC",
)
# so much later than everything else
LATE = 8
# for the routes of the neighbors behind a restart, in s
DEFER = 10
END_OF_RIB = bytes((0, 25, wire.SAFI_EVPN))


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab.lab(request, manual_eor=True)


@pytest.fixture(scope="module")
def relay(tgen):
    "bgpd of leaf1 has its connection to zebra through it from its next start on."
    leaf = tgen.gears["leaf1"]
    options = leaf.net.daemons_options
    before = options.get("bgpd", "")
    relay = Relay(leaf)
    options["bgpd"] = "%s -z %s" % (before, RELAY)
    yield relay
    options["bgpd"] = before
    relay.close()


def said(tgen, since):
    """What leaf1 said to the peer since then, in order: "end" for End-of-RIB, and
    (route type, ESI, Ethernet tag, route distinguisher) for a route."""
    out = []
    for update, _ in tgen.exabgp.updates(LO["leaf1"], since):
        unreach = update["attrs"].get(wire.MP_UNREACH)
        if unreach and bytes(unreach[1]) == END_OF_RIB:
            out.append("end")
        for route in update["announce"]:
            if route["type"] in (wire.AD, wire.ES):
                key = (route["type"], route["esi"], route.get("etag"), str(route["rd"]))
                out.append(key)
    return out


def graceful(leaf, on):
    if on:
        restart = {"mode": "restarter", "preserve-forwarding-state": True}
        restart["select-defer-time"] = DEFER
        content = {"frr-bgp:bgp": {"all-instances": {"graceful-restart": restart}}}
        edit_ok(leaf, "merge", "/frr-bgp:bgp", content)
        return
    for name in ("mode", "preserve-forwarding-state", "select-defer-time"):
        edit_ok(leaf, "remove", "%s/graceful-restart/%s" % (INSTANCES, name))


@pytest.mark.parametrize("stays", (True, None), ids=("stays", "unset"))
def test_end_of_rib_and_a_replay_that_does_not_end(tgen, relay, stays):
    """bgpd of leaf1 restarts gracefully, and zebra's replay is not over when the time
    for the table is. Without non-revertive the End-of-RIB does not wait longer. With
    it zebra can still have a role that another node would take over: the neighbors
    keep the route from before until the replay is over."""
    lab.start(tgen)
    leaf, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    lab.edit_segment(
        leaf, ONE, preference=300, **({"non-revertive": True} if stays else {})
    )
    graceful(leaf, True)

    def ended():
        "The peer says its own again until its side of the session is up too."
        tgen.exabgp.end_of_rib()
        return "end" in said(tgen, since)

    try:
        topotest.expect_within(lambda: lab.sessions(tgen), None, 60, "the sessions")
        tgen.exabgp.end_of_rib()
        since = tgen.exabgp.mark(LO["leaf1"])
        kill_router_daemons(tgen, "leaf1", ["bgpd"], save_config=False)
        relay.do("hold " + " ".join(map(str, zapi_commands(*REPLAY))))
        try:
            start_router_daemons(tgen, "leaf1", ["bgpd"])
            topotest.expect_within(lambda: lab.sessions(tgen), None, 60, "the sessions")
            up = time.monotonic()
            if stays:
                while time.monotonic() < up + 3 * DEFER:
                    assert not ended(), "in front of the end of zebra's replay"
                    topotest.sleep(1, "the End-of-RIB is held")
                assert lab.has_es_route(leaf2, LO["leaf1"]), "the route from before"
            else:
                topotest.expect_within(ended, True, 2 * DEFER, "End-of-RIB", wait=0.5)
            topotest.logger.info(
                "%s: %.1f s behind the sessions", stays, time.monotonic() - up
            )
        finally:
            relay.do("pass")
        topotest.expect_within(ended, True, 30, "the End-of-RIB behind the replay")
        if stays:
            order = said(tgen, since)
            ahead = order[: order.index("end")]
            assert [key for key in ahead if key[:2] == (wire.ES, ONE.esi)], order
    finally:
        relay.do("pass")
        graceful(leaf, False)
        lab.start(tgen, limit=60)


@pytest.mark.parametrize("late", (0, LATE), ids=("at_once", "late"))
def test_end_of_rib_is_behind_our_ad_routes(tgen, relay, late):
    """bgpd of leaf1 restarts gracefully. leaf1 says its End-of-RIB behind its own
    Ethernet Segment and A-D routes, also when zebra's replay is so late that the
    routes and the End-of-RIB of all others are here before."""
    lab.start(tgen)
    leaf = tgen.gears["leaf1"]
    restart = {"mode": "restarter", "preserve-forwarding-state": True}
    content = {"frr-bgp:bgp": {"all-instances": {"graceful-restart": restart}}}
    edit_ok(leaf, "merge", "/frr-bgp:bgp", content)

    def peer_ends():
        "The peer says it again until its side of the session is up too."
        tgen.exabgp.end_of_rib()
        return ends_received(leaf, lab.PEER)

    try:
        topotest.expect_within(lambda: lab.sessions(tgen), None, 60, "the sessions")
        tgen.exabgp.end_of_rib()
        since = tgen.exabgp.mark(LO["leaf1"])
        kill_router_daemons(tgen, "leaf1", ["bgpd"], save_config=False)
        numbers = " ".join(map(str, zapi_commands(*REPLAY)))
        relay.do("hold " + numbers if late else "pass")
        try:
            start_router_daemons(tgen, "leaf1", ["bgpd"])
            leaf.vtysh_cmd("debug bgp graceful-restart")
            topotest.expect_within(lambda: lab.sessions(tgen), None, 60, "the sessions")
            topotest.expect_within(
                peer_ends, True, 30, "the End-of-RIB of the peer", wait=1
            )
            for name in ("leaf2", "leaf3"):
                topotest.expect_within(
                    lambda at=LO[name]: ends_received(leaf, at),
                    True,
                    30,
                    "the End-of-RIB of " + name,
                )
            if late:
                topotest.sleep(late, "nothing but the replay is open")
                early = said(tgen, since)
                assert early == [], "before zebra's replay: %s" % early
        finally:
            relay.do("pass")
        topotest.expect_within(
            lambda: None if "end" in said(tgen, since) else open_words(leaf),
            None,
            60,
            "the End-of-RIB of leaf1",
        )
        # what comes behind it would be here
        topotest.sleep(3, "all routes of leaf1")
        order = said(tgen, since)
        end = order.index("end")
        ahead, behind = order[:end], order[end + 1 :]
        for segment in (ONE, TWO):
            mine = {key for key in ahead if key[1] == segment.esi}
            count = {
                "ES": len([key for key in mine if key[0] == wire.ES]),
                "per ES": len([key for key in mine if key[2] == wire.MAX_ET]),
                "per EVI": len([key for key in mine if key[2] == 0]),
            }
            want = {"ES": 1, "per ES": 1, "per EVI": len(VLANS)}
            assert count == want, "ahead of End-of-RIB: %s, behind: %s" % (
                count,
                behind,
            )
        assert behind == [], "behind End-of-RIB: %s" % behind
    finally:
        for name in ("mode", "preserve-forwarding-state"):
            edit_ok(leaf, "remove", "%s/graceful-restart/%s" % (INSTANCES, name))
        lab.start(tgen, limit=60)


def open_words(leaf):
    "What the end of the restart of bgpd waits for."
    out = leaf.vtysh_cmd("show bgp vrfs json", isjson=True)
    return out["vrfs"]["default"].get("gracefulRestartTables")


def ends_received(leaf, address):
    "Whether bgpd has the End-of-RIB of the neighbor for L2VPN EVPN."
    out = leaf.vtysh_cmd("show bgp neighbors %s json" % address, isjson=True)
    info = out.get(address, {}).get("gracefulRestartInfo", {})
    ends = info.get("endOfRibRecv", {})
    return any("evpn" in name.lower() and there for name, there in ends.items())
