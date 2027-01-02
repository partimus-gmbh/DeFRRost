#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the site sends into a leaf that comes back does not return to the site. Another
leaf holds back what it gets from a node of the segment, and knows such a node by its
Ethernet Segment route: a leaf that floods has to have that route out, also while
non-revertive lets it wait for what the others say. See election_lab.py for the topology.

h1 sends a broadcast into its port to leaf1 every 10 ms. One that comes out at another
port of h1 is one that leaf2, the forwarder, let out as if leaf1 were on no segment.
"""

import contextlib
import os
import sys

import pytest
from lib import topotest
from lib.common_config import kill_router_daemons
from lib.evpn_df_election import DONT_PREEMPT, HIGHEST, LOWEST, say
from lib.mgmt_edit import edit_ok

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

import election_lab as lab
from election_lab import AC_DF, ALL, NONE, ONE, VLANS

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

INSTANCES = "/frr-bgp:bgp/all-instances"
BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
# the port of h1 at each leaf
LINK = {"leaf1": "h1-eth0", "leaf2": "h1-eth1"}
# nobody has this address
NEW = "10.0.0.99"
NEIGHBOR = {"frr-bgp:bgp": {"neighbor": [{"address": NEW, "remote-as": 65000}]}}
VLAN = VLANS[0]
# the ms a route has from leaf1 to the ports of leaf2, and with the sanitizer
ROUTE, ROUTE_SANITIZER = 300, 500
SETTING = pytest.mark.parametrize("stays", (True, None), ids=("stays", "unset"))


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab.lab(request, manual_eor=True)


@pytest.fixture(autouse=True)
def as_it_was(tgen):
    "All ports are up and all neighbors told all they have."
    link(tgen, "leaf1", "up")
    link(tgen, "leaf2", "up")
    topotest.expect_within(lambda: lab.sessions(tgen), None, 60, "the sessions")
    tgen.exabgp.end_of_rib()
    lab.start(tgen, limit=30)
    yield
    link(tgen, "leaf1", "up")
    link(tgen, "leaf2", "up")


def link(tgen, name, state):
    lab.run(tgen.gears["h1"], "ip link set %s %s" % (LINK[name], state))


def ports(leaf1, leaf2):
    return {("leaf1", "h1"): leaf1, ("leaf2", "h1"): leaf2}


def entries(tgen, stays, **election):
    "leaf1 has the higher preference. stays: non-revertive, None: unset."
    if stays is not None:
        election["non-revertive"] = stays
    lab.edit_segment(tgen.gears["leaf1"], ONE, preference=300, **election)
    lab.edit_segment(tgen.gears["leaf2"], ONE, preference=200, **election)


def says(tgen, preference, stays, algorithm=HIGHEST, limit=30):
    "The route of leaf1 as the peer has it."
    caps = AC_DF | (DONT_PREEMPT if stays else 0)
    topotest.expect_within(
        lambda: lab.sent(tgen, "leaf1"),
        [say(algorithm, caps, preference)],
        limit,
        "the route of leaf1",
    )


def says_when_back(tgen, stays):
    says(tgen, *((200, False) if stays else (300, False)))


def came_back(tgen, site, what):
    "The ms for which h1 got its own frames again, at the end none."
    topotest.sleep(1, "the frames that are under way")
    back, flooded = site.back()
    first = {leaf: min(had, default=None) for leaf, had in flooded.items()}
    after = sorted(number - first["leaf2"] for number in back) if back else []
    took = len(back) * site.every
    topotest.logger.info(
        "%s: back for %d ms, the last one %s ms behind the first that leaf2 got",
        what,
        took,
        after[-1] * site.every if after else "-",
    )
    assert flooded.get("leaf2"), "leaf1 floods nothing"
    limit = ROUTE_SANITIZER if lab.has_sanitizer(tgen.gears["leaf1"]) else ROUTE
    assert took <= limit, "%s: h1 had its own frames again for %d ms" % (what, took)


def restarts(tgen, daemon):
    "The new one has its configuration from mgmtd as it is now, and not from the start."
    kill_router_daemons(tgen, "leaf1", [daemon], save_config=False)
    error = tgen.gears["leaf1"].net.startRouterDaemons([daemon], replay_config=False)
    assert not error, error
    topotest.expect_within(lambda: lab.sessions(tgen), None, 60, "the sessions")


@contextlib.contextmanager
def graceful(leaf):
    restart = {"mode": "restarter", "preserve-forwarding-state": True}
    content = {"frr-bgp:bgp": {"all-instances": {"graceful-restart": restart}}}
    edit_ok(leaf, "merge", "/frr-bgp:bgp", content)
    try:
        yield
    finally:
        for name in ("mode", "preserve-forwarding-state"):
            edit_ok(leaf, "remove", "%s/graceful-restart/%s" % (INSTANCES, name))


def back_beside_leaf2(tgen):
    "The port of leaf1 goes, leaf2 is in charge."
    lab.opened(tgen, ports(ALL, NONE), "leaf1 is the best", 30)
    link(tgen, "leaf1", "down")
    lab.opened(tgen, ports(NONE, ALL), "leaf2 is in charge")


@SETTING
def test_port_returns(tgen, stays):
    entries(tgen, stays)
    back_beside_leaf2(tgen)
    with lab.Site(tgen, "leaf1", VLAN) as site:
        link(tgen, "leaf1", "up")
        says_when_back(tgen, stays)
        came_back(tgen, site, "the port returns, %s" % stays)


@pytest.mark.parametrize(
    "algorithm, code, least",
    (("preference", HIGHEST, 0), ("lowest-preference", LOWEST, 65535)),
    ids=("highest", "lowest"),
)
def test_what_it_says_while_it_waits(tgen, algorithm, code, least):
    """The first routes of a new neighbor are awaited for 10 s, the port returns within
    them: its route is out at once, with the preference that wins against nobody."""
    leaf = tgen.gears["leaf1"]
    entries(tgen, True, algorithm=algorithm)
    first = algorithm == "preference"
    lab.opened(tgen, ports(ALL, NONE) if first else ports(NONE, ALL), "the best", 30)
    link(tgen, "leaf1", "down")
    lab.opened(tgen, ports(NONE, ALL), "leaf2 is in charge")
    edit_ok(leaf, "merge", BGP, NEIGHBOR)
    try:
        link(tgen, "leaf1", "up")
        says(tgen, least, False, code, limit=lab.SOON)
        lab.stays(tgen, ports(NONE, ALL), "leaf1 waits", seconds=4)
        says(tgen, least, False, code, limit=1)
        shown = lab.bgp_segment(leaf)["election"]
        assert not shown["firstRoutesIn"], shown
        assert shown["preferenceInUse"] == least, shown
        assert "first routes" in shown["ownRoute"], shown
    finally:
        edit_ok(leaf, "remove", "%s/neighbor[address='%s']" % (BGP, NEW))
    says(tgen, *((200, False) if first else (300, True)), code)
    lab.stays(tgen, ports(NONE, ALL), "leaf2 keeps the role", seconds=2)


@SETTING
def test_new_neighbor_while_the_port_waits(tgen, stays):
    leaf = tgen.gears["leaf1"]
    entries(tgen, stays)
    back_beside_leaf2(tgen)
    try:
        with lab.Site(tgen, "leaf1", VLAN) as site:
            link(tgen, "leaf1", "up")
            edit_ok(leaf, "merge", BGP, NEIGHBOR)
            says_when_back(tgen, stays)
            came_back(tgen, site, "a new neighbor, %s" % stays)
    finally:
        edit_ok(leaf, "remove", "%s/neighbor[address='%s']" % (BGP, NEW))


@SETTING
def test_ranges_of_the_other_end(tgen, stays):
    """Some EVIs go by the lowest preference: no preference loses at both ends by itself,
    the one of leaf2 with the wish to be preempted does."""
    entries(tgen, stays, **{"evi-range": [{"start": 1, "end": 105}]})
    link(tgen, "leaf1", "down")
    lab.opened(tgen, ports(NONE, ALL), "leaf2 is in charge", 30)
    with lab.Site(tgen, "leaf1", VLANS[-1]) as site:
        link(tgen, "leaf1", "up")
        says_when_back(tgen, stays)
        came_back(tgen, site, "with ranges, %s" % stays)


@SETTING
@pytest.mark.parametrize("keeps", (False, True), ids=("plain", "graceful"))
def test_bgpd_restarts(tgen, keeps, stays):
    with graceful(tgen.gears["leaf1"]) if keeps else contextlib.nullcontext():
        topotest.expect_within(lambda: lab.sessions(tgen), None, 60, "the sessions")
        tgen.exabgp.end_of_rib()
        entries(tgen, stays)
        lab.opened(tgen, ports(ALL, NONE), "leaf1 is the best", 30)
        with lab.Site(tgen, "leaf1", VLAN) as site:
            restarts(tgen, "bgpd")
            topotest.sleep(2, "the scripted neighbor takes its time")
            tgen.exabgp.end_of_rib()
            says_when_back(tgen, stays)
            topotest.sleep(4, "what would move behind it")
            came_back(tgen, site, "bgpd, graceful %s, %s" % (keeps, stays))


@SETTING
def test_zebra_restarts(tgen, stays):
    entries(tgen, stays)
    lab.opened(tgen, ports(ALL, NONE), "leaf1 is the best", 30)
    with lab.Site(tgen, "leaf1", VLAN) as site:
        restarts(tgen, "zebra")
        lab.opened(tgen, ports(ALL, NONE), "leaf1 is the best", 60)
        came_back(tgen, site, "zebra, %s" % stays)


def test_setting_comes_and_goes(tgen):
    "A commit takes no route back, so none is missed."
    entries(tgen, None)
    lab.opened(tgen, ports(ALL, NONE), "leaf1 is the best", 30)
    with lab.Site(tgen, "leaf1", VLAN) as site:
        for stays in (True, None, True):
            entries(tgen, stays)
            says(tgen, 300, stays)
            lab.stays(tgen, ports(ALL, NONE), "nothing moves", seconds=1)
        came_back(tgen, site, "the setting comes and goes")


@SETTING
def test_alone(tgen, stays):
    "Nobody else is there: leaf1 floods to leaf3 from the moment its port is up."
    entries(tgen, stays)
    link(tgen, "leaf2", "down")
    lab.opened(tgen, ports(ALL, NONE), "leaf1 is alone", 30)
    link(tgen, "leaf1", "down")
    lab.opened(tgen, ports(NONE, NONE), "nobody", 30)
    with lab.Site(tgen, "leaf1", VLAN) as site:
        link(tgen, "leaf1", "up")
        lab.opened(tgen, ports(ALL, NONE), "leaf1 forwards again", lab.START)
        topotest.sleep(1, "the frames that are under way")
        _, flooded = site.back()
    had = sorted(flooded["leaf3"])
    missed = (had[-1] - had[0] + 1 - len(had)) * site.every
    topotest.logger.info("alone, %s: missed for %d ms", stays, missed)
    assert missed <= 50, "leaf3 missed frames for %d ms" % missed
