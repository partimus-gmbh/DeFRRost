#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A node that comes back to a segment leaves the role to the one in charge, when both
have non-revertive (Don't Preempt, RFC 9785): it says the preference of that one, and
its own again once that one is gone. See election_lab.py for the topology.
"""

import functools
import os
import sys

import pytest
from lib import topotest
from lib.common_config import kill_router_daemons, stop_router_daemons
from lib.evpn_df_election import DONT_PREEMPT, HIGHEST, LOWEST, say
from lib.mgmt_edit import edit_ok

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

import election_lab as lab
from election_lab import AC_DF, ALL, LO, NONE, ONE, PAIR, SROS1, VLANS, VNI

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

INSTANCES = "/frr-bgp:bgp/all-instances"
# the port of h1 at each leaf
LINK = {"leaf1": "h1-eth0", "leaf2": "h1-eth1"}
# the wait of a return, 3 s, and the way of its route
BACK = 12
VLAN = VLANS[0]
# a kill that saves the configuration would keep what a case has changed for later ones
killed = functools.partial(kill_router_daemons, save_config=False)
ends = pytest.mark.parametrize(
    "end", (killed, stop_router_daemons), ids=("killed", "stopped")
)


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab.lab(request, manual_eor=True)


@pytest.fixture(autouse=True)
def as_it_was(tgen):
    "All ports are up and all neighbors told all they have."
    links(tgen, up=PAIR)
    topotest.expect_within(lambda: lab.sessions(tgen), None, 60, "the sessions")
    tgen.exabgp.end_of_rib()
    lab.start(tgen)
    yield
    links(tgen, up=PAIR)


def links(tgen, up=(), down=()):
    for name, state in [(n, "up") for n in up] + [(n, "down") for n in down]:
        lab.run(tgen.gears["h1"], "ip link set %s %s" % (LINK[name], state))
    for name in down:
        lab.has_left(tgen, name)


def ports(leaf1, leaf2):
    return {("leaf1", "h1"): leaf1, ("leaf2", "h1"): leaf2}


def entry(tgen, name, preference, stays, **election):
    "stays: non-revertive, None: unset."
    if stays is not None:
        election["non-revertive"] = stays
    lab.edit_segment(tgen.gears[name], ONE, preference=preference, **election)


def peer(tgen, *communities):
    "The routes of a third member with these communities."
    lab.announce(
        tgen, lab.scripted_route(SROS1, *communities), *lab.ad_routes(SROS1, VLANS)
    )


def says(tgen, name, preference, stays, algorithm=HIGHEST, limit=BACK):
    "The route of the leaf as the peer has it."
    caps = AC_DF | (DONT_PREEMPT if stays else 0)
    topotest.expect_within(
        lambda: lab.sent(tgen, name),
        [say(algorithm, caps, preference)],
        limit,
        "the route of " + name,
    )


def election(leaf):
    return lab.bgp_segment(leaf)["election"]


def forwarders(stream, first=0):
    "The ports of h1 that had the frames since the round first, each once in a row."
    out = []
    for ports_of_round in stream.rounds()[VLAN][first:]:
        if len(ports_of_round) == 1 and ports_of_round != out[-1:]:
            out += ports_of_round
    return out


@pytest.mark.parametrize(
    "algorithm, prefs",
    (("preference", (300, 200, 100)), ("lowest-preference", (100, 200, 300))),
    ids=("highest", "lowest"),
)
def test_returning_leaf_takes_no_role(tgen, algorithm, prefs):
    """The port of the best one goes and comes. The next one goes on, no frame is lost or
    there twice at the return. When that one goes, the first says its own again."""
    code = {"preference": HIGHEST, "lowest-preference": LOWEST}[algorithm]
    leaf = tgen.gears["leaf1"]
    peer(tgen, say(code, AC_DF | DONT_PREEMPT, prefs[2]))
    for name, preference in zip(PAIR, prefs):
        entry(tgen, name, preference, True, algorithm=algorithm)
        says(tgen, name, preference, True, code)
    lab.opened(tgen, ports(ALL, NONE), "leaf1 is the best")
    links(tgen, down=["leaf1"])
    lab.opened(tgen, ports(NONE, ALL), "leaf2 is in charge")
    with lab.Stream(tgen, {VLAN: VNI[VLAN]}, 10) as stream:
        topotest.expect_within(
            lambda: stream.steady(LINK["leaf2"]), None, 20, "one of each before"
        )
        before = len(stream.rounds()[VLAN])
        links(tgen, up=["leaf1"])
        says(tgen, "leaf1", prefs[1], False, code)
        topotest.sleep(4, "what leaf1 would do with its route")
        after = stream.rounds()[VLAN][before:]
        assert not stream.lost()
    wrong = [got for got in after if got != [LINK["leaf2"]]]
    assert not wrong, "%d of %d rounds: %s" % (len(wrong), len(after), wrong[:5])
    assert len(after) > 400
    shown = election(leaf)
    assert shown["preferenceTaken"] and shown["preferenceInUse"] == prefs[1], shown
    assert shown["preference"] == prefs[0], shown
    links(tgen, down=["leaf2"])
    says(tgen, "leaf1", prefs[0], True, code)
    lab.opened(tgen, ports(ALL, NONE), "leaf1 has the role again")
    assert not election(leaf)["preferenceTaken"]


def test_sros_in_charge(tgen):
    "The octets of an SR OS that stays, and ours beside them."
    entry(tgen, "leaf1", 200, True)
    entry(tgen, "leaf2", 50, True)
    says(tgen, "leaf1", 200, True)
    links(tgen, down=["leaf1"])
    peer(tgen, bytes.fromhex("060602c000000064"))
    lab.opened(tgen, ports(NONE, NONE), "the peer is in charge")
    links(tgen, up=["leaf1"])
    topotest.expect_within(
        lambda: lab.sent(tgen, "leaf1"),
        [bytes.fromhex("0606024000000064")],
        BACK,
        "the route of leaf1",
    )
    lab.stays(tgen, ports(NONE, NONE), "leaf1 is back")


@pytest.mark.parametrize(
    "leaf1, leaf2", ((True, False), (True, None), (False, True), (None, True))
)
def test_one_side_alone(tgen, leaf1, leaf2):
    "All nodes need the setting. With one that lacks it the role goes back as without it."
    entry(tgen, "leaf1", 300, leaf1)
    entry(tgen, "leaf2", 200, leaf2)
    says(tgen, "leaf1", 300, leaf1)
    says(tgen, "leaf2", 200, leaf2)
    links(tgen, down=["leaf1"])
    lab.opened(tgen, ports(NONE, ALL), "leaf2 is in charge")
    links(tgen, up=["leaf1"])
    lab.opened(tgen, ports(ALL, NONE), "leaf1 has the role again", BACK)
    says(tgen, "leaf1", 300, leaf1)


def test_a_commit_moves_the_role_back(tgen):
    "A new preference, and the setting that goes, are what the operator wants."
    entry(tgen, "leaf1", 300, True)
    entry(tgen, "leaf2", 200, True)
    for preference, stays in ((301, True), (301, None)):
        links(tgen, down=["leaf1"])
        lab.opened(tgen, ports(NONE, ALL), "leaf2 is in charge")
        links(tgen, up=["leaf1"])
        says(tgen, "leaf1", 200, False)
        lab.stays(tgen, ports(NONE, ALL), "leaf1 is back", seconds=2)
        entry(tgen, "leaf1", preference, stays)
        says(tgen, "leaf1", preference, stays, limit=lab.SOON)
        lab.opened(tgen, ports(ALL, NONE), "leaf1 was told to")


def bgpd_restarts(tgen, name, end=killed):
    "The new one has its configuration from mgmtd as it is now, and not from the start."
    end(tgen, name, ["bgpd"])
    error = tgen.gears[name].net.startRouterDaemons(["bgpd"], replay_config=False)
    assert not error, error
    topotest.expect_within(lambda: lab.sessions(tgen), None, 60, "the sessions")


@pytest.mark.parametrize("stays", (True, None), ids=("stays", "unset"))
def test_leaf_that_starts_waits_for_the_neighbors(tgen, stays):
    """bgpd of leaf1 starts, and one neighbor did not say its End-of-RIB yet: leaf1 does
    not know whether another node is in charge, and says what takes no role. Without the
    setting it says its own."""
    leaf = tgen.gears["leaf1"]
    entry(tgen, "leaf1", 300, stays)
    entry(tgen, "leaf2", 200, stays)
    says(tgen, "leaf1", 300, stays)
    bgpd_restarts(tgen, "leaf1")
    shown = election(leaf)
    if stays:
        assert not shown["firstRoutesIn"], shown
        assert "first routes" in shown["ownRoute"], shown
        assert "EVPN sessions" in shown["firstRoutesWait"], shown
        says(tgen, "leaf1", 0, False, limit=2)
        tgen.exabgp.end_of_rib()
        says(tgen, "leaf1", 200, False)
        lab.stays(tgen, ports(NONE, ALL), "leaf2 is in charge", seconds=2)
    else:
        says(tgen, "leaf1", 300, False, limit=2)
        tgen.exabgp.end_of_rib()
        lab.opened(tgen, ports(ALL, NONE), "leaf1 has the role again", BACK)


def graceful(leaf, on):
    if on:
        restart = {"mode": "restarter", "preserve-forwarding-state": True}
        content = {"frr-bgp:bgp": {"all-instances": {"graceful-restart": restart}}}
        edit_ok(leaf, "merge", "/frr-bgp:bgp", content)
        return
    for name in ("mode", "preserve-forwarding-state"):
        edit_ok(leaf, "remove", "%s/graceful-restart/%s" % (INSTANCES, name))


@ends
@pytest.mark.parametrize("stays", (True, None), ids=("stays", "unset"))
@pytest.mark.parametrize("restarts", (True, False), ids=("graceful", "plain"))
def test_bgpd_restart(tgen, restarts, stays, end):
    """bgpd of the forwarder restarts, by a crash or by a stop. With the setting the role
    moves once to the other leaf, which keeps it, and never both forward. Without it a
    graceful restart moves nothing and loses nothing, and another one moves the role
    there and back."""
    leaf = tgen.gears["leaf1"]
    graceful(leaf, restarts)
    try:
        topotest.expect_within(lambda: lab.sessions(tgen), None, 60, "the sessions")
        tgen.exabgp.end_of_rib()
        entry(tgen, "leaf1", 300, stays)
        entry(tgen, "leaf2", 200, stays)
        lab.opened(tgen, ports(ALL, NONE), "leaf1 is the best", 30)
        with lab.Stream(tgen, {VLAN: VNI[VLAN]}, 10) as stream:
            topotest.expect_within(
                lambda: stream.steady(LINK["leaf1"]), None, 20, "one of each before"
            )
            before = len(stream.rounds()[VLAN])
            bgpd_restarts(tgen, "leaf1", end)
            tgen.exabgp.end_of_rib()
            says(tgen, "leaf1", *((200, False) if stays else (300, False)), limit=30)
            topotest.expect_within(stream.steady, None, 30, "one forwards")
            topotest.sleep(4, "what would move behind it")
            assert not stream.lost()
            seen = stream.rounds()[VLAN][before:]
            had = forwarders(stream, before)
        times = "twice for %d ms, not at all for %d ms" % (
            sum(len(got) > 1 for got in seen) * stream.every,
            sum(not got for got in seen) * stream.every,
        )
        topotest.logger.info("%s: %s", had, times)
        there, other = LINK["leaf1"], LINK["leaf2"]
        if stays:
            assert had == [there, other], times
            assert not restarts or all(len(got) < 2 for got in seen), times
        elif restarts:
            assert all(got == [there] for got in seen), "%s: %s" % (had, times)
        else:
            assert had == [there, other, there], times
    finally:
        graceful(leaf, False)


@ends
@pytest.mark.parametrize("stays", (True, None), ids=("stays", "unset"))
def test_bgpd_restart_alone(tgen, stays, end):
    "A graceful restart at the only leaf of the segment loses nothing."
    leaf = tgen.gears["leaf1"]
    graceful(leaf, True)
    try:
        topotest.expect_within(lambda: lab.sessions(tgen), None, 60, "the sessions")
        tgen.exabgp.end_of_rib()
        entry(tgen, "leaf1", 300, stays)
        links(tgen, down=["leaf2"])
        lab.opened(tgen, ports(ALL, NONE), "leaf1 is alone", 30)
        with lab.Stream(tgen, {VLAN: VNI[VLAN]}, 10) as stream:
            topotest.expect_within(
                lambda: stream.steady(LINK["leaf1"]), None, 20, "one of each before"
            )
            before = len(stream.rounds()[VLAN])
            bgpd_restarts(tgen, "leaf1", end)
            tgen.exabgp.end_of_rib()
            says(tgen, "leaf1", 300, stays, limit=30)
            topotest.sleep(6, "what the end of the restart would close")
            assert not stream.lost()
            seen = stream.rounds()[VLAN][before:]
        dark = sum(got != [LINK["leaf1"]] for got in seen) * stream.every
        assert not dark, "not at all or twice for %d ms" % dark
    finally:
        graceful(leaf, False)
