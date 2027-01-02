#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A leaf starts, and one of its neighbors has no session: is that the one that serves?

leaf1 and leaf2 have a segment where one node is open, below a switch with a trunk to
each. leaf2 starts, hears leaf3 at once, and leaf1 later or never. It waits for leaf1 for
as long as the startup delay says, 10 seconds at least, and for 10 seconds where leaf3
passes on what the others say. Behind the wait the election has 3 seconds more.
"""

import contextlib
import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
import mode_cases as cases
from downstream import Ruler
from lib.common_config import (
    kill_router_daemons,
    start_router_daemons,
    stop_router_daemons,
)
from lib.mgmt_edit import config, edit_ok
from mode_drivers import Configured
from mode_lab import (
    LO,
    VLANS,
    bgp_segment,
    end_of_rib,
    lab,
    run,
    sessions,
    within,
    zebra_segment,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

BGP = cases.DEFAULT_BGP
NEIGHBOR = BGP + "/neighbor[address='%s']"
EVPN = "/address-family/l2vpn-evpn"
BOTH_DAEMONS = ["zebra", "bgpd"]
# in s: what a neighbor without a session has at least, the wait of the election behind
# it, and what the start of the timers and a look at the roles may add
AT_LEAST, ELECTION, MARGIN = 10, 3, 4
# far longer than any test waits
LONG = 300
# a neighbor that nobody has
NOBODY = "10.0.0.77"


@pytest.fixture(scope="module")
def tgen(request):
    yield from lab(request, manual_eor=True)


@pytest.fixture(scope="module", autouse=True)
def _ready(tgen):
    "Every node has ended its own start: nobody waits for one that says it restarts."
    for name in ("leaf1", "leaf2"):
        within(60, sessions(tgen, name), "all sessions")
    end_of_rib(tgen, "leaf1")
    for name in ("leaf1", "leaf3"):
        cases.start_is_over(tgen.gears[name])
    within(60, sessions(tgen, "leaf1"), "all sessions")
    end_of_rib(tgen, "leaf1")


@pytest.fixture(name="driver")
def fixture_driver(tgen):
    within(60, sessions(tgen, "leaf2"), "the sessions of leaf2")
    yield Configured(tgen)
    _delay(tgen, 0)
    within(60, sessions(tgen, "leaf2"), "the sessions of leaf2")
    cases.clean_up(tgen)


#
# what the tests do
#


def _delay(tgen, seconds):
    config(
        tgen.gears["leaf2"],
        "configure terminal\nevpn mh startup-delay %d\nend\n" % seconds,
    )


def _segment(tgen, driver, mode="single-active"):
    "leaf1 serves. A port-active segment has the same preferences."
    cases.start(tgen, driver, "single-active")
    if mode != "single-active":
        for name in ("leaf1", "leaf2"):
            driver.set(name, mode=mode)
        within(20, _open_at(tgen, "leaf1", True), "leaf1 serves")
        within(20, _open_at(tgen, "leaf2", False), "leaf2 does not")


def _open(tgen, name):
    return zebra_segment(tgen.gears[name]).get("forwarderEviCount", 0)


def _open_at(tgen, name, want):
    "A check: the leaf has the VLANs of the segment open, or none of them."

    def check():
        now = _open(tgen, name)
        good = now == len(VLANS) if want else now == 0
        return None if good else "%s has %s open" % (name, now)

    return check


@contextlib.contextmanager
def _without_leaf1(tgen):
    "leaf2 and leaf1 do not reach each other's BGP. The object ends it before the block does."
    leaf2 = tgen.gears["leaf2"]
    rules = ("INPUT -p tcp -s %s -j DROP", "OUTPUT -p tcp -d %s -j DROP")

    class Cut:
        there = True

        def ends(self):
            if self.there:
                run(leaf2, *("iptables -D " + rule % LO["leaf1"] for rule in rules))
            self.there = False

    run(leaf2, *("iptables -I " + rule % LO["leaf1"] for rule in rules))
    cut = Cut()
    try:
        yield cut
    finally:
        cut.ends()


class NoRoute:
    "The underlay has no way from leaf2 to leaf1: next-hop tracking says so of a blackhole."

    def __init__(self, tgen):
        self.leaf2, self.there = tgen.gears["leaf2"], False

    def goes(self):
        run(self.leaf2, "ip route add blackhole %s/32" % LO["leaf1"])
        self.there = True

    def comes(self):
        if self.there:
            run(self.leaf2, "ip route del blackhole %s/32" % LO["leaf1"])
        self.there = False


def _starts(tgen, daemons, in_order=False):
    """The daemons of leaf2 are new. The time at which leaf3 was heard. The delay is in the
    file that zebra reads: it is written while the old zebra is there to tell it."""
    tgen.gears["leaf2"].vtysh_cmd("write memory")
    if in_order:
        stop_router_daemons(tgen, "leaf2", daemons)
    else:
        assert not kill_router_daemons(tgen, "leaf2", daemons, save_config=False)
    failed = start_router_daemons(tgen, "leaf2", daemons)
    assert not failed, failed
    within(60, sessions(tgen, "leaf2", LO["leaf3"]), "the session of leaf3", wait=0.1)
    return time.monotonic()


def _stays_closed(tgen, until, what):
    while time.monotonic() < until:
        now = _open(tgen, "leaf2")
        assert not now, "%s: leaf2 opened %d VLANs %.1f s too early" % (
            what,
            now,
            until - time.monotonic(),
        )
        time.sleep(0.2)


def _opens(tgen, begin, wait, what):
    "leaf2 opens so long behind begin, with the election behind it, and not before."
    _stays_closed(tgen, begin + wait, what)
    left = begin + wait + ELECTION + MARGIN - time.monotonic()
    within(left, _open_at(tgen, "leaf2", True), what)


def _awaited(tgen):
    election = bgp_segment(tgen.gears["leaf2"]).get("election", {})
    return [peer["peer"] for peer in election.get("awaitedNeighbors", [])], election


#
# the one that serves comes late
#


@pytest.mark.parametrize("mode", ("single-active", "port-active"))
@pytest.mark.parametrize("ended", ("killed", "in order"))
@pytest.mark.parametrize("daemons", (["bgpd"], BOTH_DAEMONS), ids="+".join)
def test_the_one_that_serves_comes_late(tgen, driver, daemons, ended, mode):
    """The session to leaf1 is there 20 seconds behind that to leaf3. leaf1 serves all
    the time, and leaf2 does not open beside it: no frame goes round."""
    _segment(tgen, driver, mode)
    _delay(tgen, 60)
    with Ruler(tgen, VLANS) as ruler, _without_leaf1(tgen) as cut:
        begin = _starts(tgen, daemons, ended == "in order")
        _stays_closed(tgen, begin + 20, "leaf1 is not heard yet")
        peers, election = _awaited(tgen)
        assert peers == [LO["leaf1"]], election
        assert not election["firstRoutesIn"], election
        cut.ends()
        within(30, sessions(tgen, "leaf2", LO["leaf1"]), "the session of leaf1")
        _stays_closed(tgen, time.monotonic() + 8, "leaf1 is heard")
        assert _awaited(tgen)[1]["firstRoutesIn"], _awaited(tgen)
        assert _open_at(tgen, "leaf1", True)() is None, "leaf1 serves no more"
    assert (ruler.returned, ruler.twice) == (0, 0), str(ruler)


#
# it never comes: how long
#


@pytest.fixture(name="dead")
def fixture_dead(tgen, driver):
    "leaf1 is gone: it has no port to the switch, and leaf2 does not reach it."
    _segment(tgen, driver)
    cases.link(tgen, driver, "leaf1", "down")
    within(30, _open_at(tgen, "leaf2", True), "leaf2 takes over")
    with _without_leaf1(tgen) as cut:
        yield cut
    cases.link(tgen, driver, "leaf1", "up")


@pytest.mark.parametrize("delay, wait", ((0, AT_LEAST), (5, AT_LEAST), (25, 25)))
def test_a_neighbor_never_comes(tgen, dead, delay, wait):
    _delay(tgen, delay)
    begin = _starts(tgen, BOTH_DAEMONS)
    _opens(tgen, begin, wait - 1, "a delay of %d s" % delay)


@pytest.mark.parametrize(
    "at, delay, wait",
    ((5, 20, 20), (15, 5, 15), (5, 0, AT_LEAST)),
    ids=("shorter", "over", "none"),
)
def test_the_delay_changes_in_the_wait(tgen, dead, at, delay, wait):
    "It counts from the first session, whenever it was said."
    _delay(tgen, LONG)
    begin = _starts(tgen, BOTH_DAEMONS)
    _stays_closed(tgen, begin + at, "in front of the change")
    _delay(tgen, delay)
    _opens(tgen, begin, wait - 1, "a delay of %d s since %d s" % (delay, at))


def test_the_delay_grows_in_the_wait(tgen, dead):
    _delay(tgen, 15)
    begin = _starts(tgen, BOTH_DAEMONS)
    _stays_closed(tgen, begin + 5, "in front of the change")
    _delay(tgen, 30)
    _opens(tgen, begin, 30 - 1, "a delay that grew")


@pytest.mark.parametrize("how", ("shut down", "removed", "without EVPN"))
def test_the_neighbor_is_taken_out(tgen, dead, how):
    "The operator says that nobody comes: the wait is over at once."
    leaf2, path = tgen.gears["leaf2"], NEIGHBOR % LO["leaf1"]
    entry = {"address": LO["leaf1"], "remote-as": 65000}
    entry["timers"] = {"keepalive": 1, "holdtime": 3, "connect-retry": 1}
    _delay(tgen, LONG)
    begin = _starts(tgen, BOTH_DAEMONS)
    _stays_closed(tgen, begin + 16, "in front of the change")
    off = {"admin-state": "disable"}
    if how == "removed":
        edit_ok(leaf2, "remove", path)
    else:
        if how != "shut down":
            off = {"address-family": {"l2vpn-evpn": off}}
        edit_ok(leaf2, "merge", BGP, {"frr-bgp:bgp": {"neighbor": [{**entry, **off}]}})
    try:
        _opens(tgen, time.monotonic(), 0, "leaf1 is " + how)
    finally:
        edit_ok(leaf2, "replace", path, {"frr-bgp:neighbor": [entry]})


#
# it is not there at all
#


@pytest.fixture(name="route")
def fixture_route(tgen, dead):  # pylint: disable=unused-argument
    "leaf1 is gone, and so is its address when a test says so."
    route = NoRoute(tgen)
    yield route
    route.comes()


def test_the_dead_neighbor_has_no_route(tgen, route):
    "What the underlay does not reach serves nobody that leaf2 could meet: 10 seconds."
    _delay(tgen, LONG)
    route.goes()
    begin = _starts(tgen, BOTH_DAEMONS)
    _opens(tgen, begin, AT_LEAST - 1, "leaf1 has no route")


def test_the_route_goes_in_the_wait(tgen, route):
    "The 10 seconds begin when it goes."
    _delay(tgen, LONG)
    begin = _starts(tgen, BOTH_DAEMONS)
    _stays_closed(tgen, begin + 16, "leaf1 has a route")
    route.goes()
    _opens(tgen, time.monotonic(), AT_LEAST - 1, "the route went")


def test_the_route_comes_in_the_wait(tgen, route):
    "leaf1 can be there after all, so it has the whole delay again."
    _delay(tgen, 30)
    route.goes()
    begin = _starts(tgen, BOTH_DAEMONS)
    _stays_closed(tgen, begin + 5, "leaf1 has no route")
    route.comes()
    _opens(tgen, begin, 30 - 1, "the route came")


#
# somebody else would name it
#


@pytest.fixture(name="reflector")
def fixture_reflector(tgen):
    "leaf3 passes on the routes of leaf1 and leaf2."
    paths = [NEIGHBOR % LO[name] + EVPN for name in ("leaf1", "leaf2")]
    data = {"frr-bgp:l2vpn-evpn": {"route-reflector-client": True}}
    for path in paths:
        edit_ok(tgen.gears["leaf3"], "merge", path, data)
    yield
    for path in paths:
        edit_ok(tgen.gears["leaf3"], "remove", path + "/route-reflector-client")


def test_a_neighbor_passes_routes_on(tgen, reflector, dead):
    "leaf3 has said what leaf1 says, so leaf1 is waited for as with any delay: 10 seconds."
    within(60, sessions(tgen, "leaf2", LO["leaf3"]), "the session of leaf3")
    _delay(tgen, LONG)
    begin = _starts(tgen, BOTH_DAEMONS)
    _opens(tgen, begin, AT_LEAST - 1, "leaf3 passes routes on")


def test_a_neighbor_names_the_one_that_serves(tgen, driver, reflector):
    "leaf2 has no session to leaf1, hears of it, and stays closed when nobody is awaited."
    _segment(tgen, driver)
    _delay(tgen, LONG)
    with _without_leaf1(tgen):
        begin = _starts(tgen, BOTH_DAEMONS)
        _stays_closed(tgen, begin + 25, "leaf1 serves")
        assert _awaited(tgen)[1]["firstRoutesIn"], _awaited(tgen)


#
# a node that runs, and a segment where all are open
#


def test_a_new_neighbor_on_a_node_that_runs(tgen, driver):
    "One that never comes holds a takeover back for 10 seconds, whatever the delay."
    leaf2 = tgen.gears["leaf2"]
    _segment(tgen, driver)
    _delay(tgen, LONG)
    new = {"address": NOBODY, "remote-as": 65000}
    edit_ok(leaf2, "merge", BGP, {"frr-bgp:bgp": {"neighbor": [new]}})
    begin = time.monotonic()
    try:
        cases.link(tgen, driver, "leaf1", "down")
        _opens(tgen, begin, AT_LEAST - 1, "leaf1 is gone")
    finally:
        edit_ok(leaf2, "remove", NEIGHBOR % NOBODY)
        cases.link(tgen, driver, "leaf1", "up")


def test_an_all_active_segment_goes_on(tgen, driver):
    """The daemons of a leaf are new, its port is not: at an all-active segment it
    forwards again when the election's wait is over, whoever is heard."""
    cases.start(tgen, driver)
    _delay(tgen, LONG)
    with _without_leaf1(tgen):
        begin = _starts(tgen, BOTH_DAEMONS)
        left = begin + ELECTION + MARGIN - time.monotonic()
        within(left, _open_at(tgen, "leaf2", True), "leaf2 forwards")
        within(
            begin + AT_LEAST + MARGIN - time.monotonic(),
            lambda: None if _awaited(tgen)[1].get("firstRoutesIn") else _awaited(tgen),
            "nobody is awaited",
        )
