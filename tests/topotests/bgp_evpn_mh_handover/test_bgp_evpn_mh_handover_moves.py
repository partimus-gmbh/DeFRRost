#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A VLAN of a single-active segment goes from one leaf to another: never open at two,
and dark for one question and its answer. A setting moves it, a leaf comes back, and
the one that gives it up, or the one that takes it over, stands or ends meanwhile.
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok

from handover_events import (
    GONE,
    ONE_HANDOVER,
    Held,
    asks,
    begin,
    end,
    leaf1_forwards,
    prefer,
    routes_since,
    says_open,
)
from handover_frames import Frames
from handover_lab import LO, REFLECTORS, lab, run, sessions, within

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

INSTANCES = "/frr-bgp:bgp/all-instances"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab(request)


@pytest.fixture(autouse=True)
def start(tgen):
    leaf1_forwards(tgen)


@pytest.mark.parametrize(
    "name, preference, taker, routes",
    [
        # the question, the answer of each other leaf and "open"
        ("leaf2", 400, "leaf2", 4),
        ("leaf3", 400, "leaf3", 4),
        # and leaf3, which is the backup now, says so before it is asked
        ("leaf1", 50, "leaf2", 5),
    ],
    ids=["leaf2-up", "leaf3-up", "leaf1-down"],
)
def test_changed_preference_is_one_handover(tgen, name, preference, taker, routes):
    with Frames(tgen) as frames:
        within(20, frames.open_at("leaf1"), "leaf1 forwards")
        mark = tgen.peers["peer1"].mark(LO["rr1"])
        prefer(tgen.gears[name], preference)
        within(20, frames.open_at(taker), "%s forwards" % taker)
        within(20, says_open(tgen, taker), "and all say so")
        time.sleep(2)
        counts = routes_since(tgen, mark)
    frames.one_forwarder(ONE_HANDOVER)
    assert max(counts.values()) <= routes, "routes for each VLAN: %s" % counts


def test_slow_peer_keeps_the_vlan(tgen):
    "bgpd of the forwarder reads nothing for 8 s, below its hold time: nobody opens."
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    with Frames(tgen) as frames:
        within(20, frames.open_at("leaf1"), "leaf1 forwards")
        with Held(leaf1, "bgpd"):
            prefer(leaf2, 400)
            time.sleep(8)
            still = frames.open_at("leaf1")()
        within(20, frames.open_at("leaf2"), "leaf2 forwards behind the answer")
    frames.one_forwarder(ONE_HANDOVER)
    assert still is None, still


def test_winner_dies_behind_its_question(tgen):
    """leaf2 has asked and its bgpd ends before the answer. leaf1 may have closed for
    it, and takes the VLANs back."""
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    with Frames(tgen) as frames:
        within(20, frames.open_at("leaf1"), "leaf1 forwards")
        with Held(leaf1, "bgpd"):
            prefer(leaf2, 400)
            within(5, asks(leaf2), "leaf2 asks")
            end(tgen, "leaf2", "bgpd")
        within(20, frames.open_at("leaf1"), "leaf1 forwards")
        time.sleep(2)
    frames.one_forwarder(GONE + 2 * ONE_HANDOVER)


def test_forwarder_dies(tgen):
    "bgpd of leaf1 ends and its port with it, as when the node loses its power."
    leaf1 = tgen.gears["leaf1"]
    try:
        with Frames(tgen) as frames:
            within(20, frames.open_at("leaf1"), "leaf1 forwards")
            run(leaf1, "ip link set leaf1-eth1 down")
            end(tgen, "leaf1", "bgpd")
            within(30, frames.open_at("leaf2"), "leaf2 forwards")
            run(leaf1, "ip link set leaf1-eth1 up")
            begin(tgen, "leaf1", "bgpd")
            within(60, frames.open_at("leaf1"), "leaf1 is back")
        frames.one_forwarder(GONE + 2 * ONE_HANDOVER)
    finally:
        run(leaf1, "ip link set leaf1-eth1 up")


def graceful(leaf, on):
    if on:
        restart = {"mode": "restarter", "preserve-forwarding-state": True}
        content = {"frr-bgp:bgp": {"all-instances": {"graceful-restart": restart}}}
        edit_ok(leaf, "merge", "/frr-bgp:bgp", content)
        return
    for name in ("mode", "preserve-forwarding-state"):
        edit_ok(leaf, "remove", "%s/graceful-restart/%s" % (INSTANCES, name))


@pytest.mark.parametrize("restarts", [False, True], ids=["no-gr", "gr"])
def test_bgpd_of_the_forwarder_ends(tgen, restarts):
    """bgpd of leaf1 is away for 10 s. Without graceful restart another leaf serves
    meanwhile. With it the others keep the word "open" of leaf1, and wait for it."""
    leaf1 = tgen.gears["leaf1"]
    if restarts:
        graceful(leaf1, True)
        within(60, sessions(tgen), "the sessions with graceful restart")
        within(60, says_open(tgen, "leaf1"), "leaf1 has the VLANs again")
    try:
        with Frames(tgen) as frames:
            within(20, frames.open_at("leaf1"), "leaf1 forwards")
            end(tgen, "leaf1", "bgpd")
            time.sleep(10)
            meanwhile = frames.open_at("leaf2")()
            begin(tgen, "leaf1", "bgpd")
            within(60, frames.open_at("leaf1"), "leaf1 is back")
        frames.one_forwarder(40 if restarts else GONE + 2 * ONE_HANDOVER)
        if not restarts:
            assert meanwhile is None, meanwhile
    finally:
        if restarts:
            graceful(leaf1, False)


class Away:
    "The leaf hears nothing of the reflector during the with block."

    def __init__(self, leaf, reflector):
        self.leaf = leaf
        self.rule = "INPUT -s %s -j DROP" % LO[reflector]

    def __enter__(self):
        run(self.leaf, "iptables -I " + self.rule)
        return self

    def __exit__(self, *_):
        run(self.leaf, "iptables -D " + self.rule)


def test_return_waits_open(tgen):
    """bgpd of leaf1 comes back and one of its neighbors is away, so it waits for that
    one's first routes. leaf2 serves until leaf1 asks."""
    leaf1 = tgen.gears["leaf1"]
    end(tgen, "leaf1", "bgpd")
    with Away(leaf1, "rr2"):
        with Frames(tgen) as frames:
            within(30, frames.open_at("leaf2"), "leaf2 forwards")
        with Frames(tgen) as frames:
            within(20, frames.open_at("leaf2"), "leaf2 forwards")
            begin(tgen, "leaf1", "bgpd")
            within(60, frames.open_at("leaf1"), "leaf1 is back")
        frames.one_forwarder(ONE_HANDOVER)


def test_start_beside_a_node_that_waits(tgen):
    """bgpd of leaf1 and of leaf2 start at once, and leaf2 waits for the first routes of a
    neighbor that is away. It answers leaf1, which so has not to wait for it."""
    leaf3 = tgen.gears["leaf3"]
    for name in ("leaf1", "leaf2"):
        end(tgen, name, "bgpd")
    run(leaf3, "ip link set leaf3-eth1 down")
    try:
        with Away(tgen.gears["leaf2"], "rr2"):
            with Frames(tgen) as frames:
                for name in ("leaf1", "leaf2"):
                    begin(tgen, name, "bgpd")
                took = within(60, frames.open_at("leaf1"), "leaf1 forwards")
                time.sleep(12)
            assert not frames.two_open(), str(frames)
            # the sessions come up and it waits for 3 s: a silent member costs 30 s
            assert took < 20, "leaf1 is open after %.1f s" % took
    finally:
        run(leaf3, "ip link set leaf3-eth1 up")


@pytest.mark.parametrize("late", [0, 2, 5])
def test_both_return_at_once(tgen, late):
    """bgpd of leaf1 and of leaf2 start at once, and what the reflectors send takes so
    many seconds. Each waits for 3 s for one it never heard. A route that takes longer
    leaves two open until it is there: that time is written down and has no limit."""
    for name in ("leaf1", "leaf2"):
        end(tgen, name, "bgpd")
    delay = "dev %s-eth0 root netem delay %ds limit 100000"
    try:
        for name in REFLECTORS if late else ():
            run(tgen.gears[name], "tc qdisc add " + delay % (name, late))
        with Frames(tgen) as frames:
            for name in ("leaf1", "leaf2"):
                begin(tgen, name, "bgpd")
            within(120, frames.open_at("leaf1"), "leaf1 forwards")
            time.sleep(5)
    finally:
        for name in REFLECTORS if late else ():
            run(tgen.gears[name], "tc qdisc del dev %s-eth0 root" % name)
    topotest.logger.info("routes take %d s: %s", late, frames)
    if late < 3:
        assert not frames.two_open(), str(frames)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
