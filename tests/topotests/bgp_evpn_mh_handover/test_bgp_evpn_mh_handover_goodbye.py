#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A leaf that gives a VLAN up says goodbye once the VLAN is closed, and the others take over
without the 3 s for a node that went. Wherever they can doubt it the 3 s stay. No frame may
come twice, whatever happens.
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from handover_events import (
    GONE,
    ONE_HANDOVER,
    Held,
    Unseen,
    WordsOfVlans,
    begin,
    end,
    leaf1_forwards,
)
from handover_frames import Frames
from handover_lab import (
    ES_PORT,
    LO,
    REFLECTORS,
    VLANS,
    lab,
    merge,
    paths,
    run,
    stays,
    within,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab(request)


@pytest.fixture(autouse=True)
def start(tgen):
    link(tgen.gears["leaf1"], True)
    for name in ("leaf1", "leaf3"):
        enable(tgen.gears[name], True)
    leaf1_forwards(tgen)


def enable(leaf, on):
    merge(leaf, **{"admin-state": "enable" if on else "disable"})


def link(leaf, up):
    run(leaf, "ip link set %s-eth1 %s" % (leaf.name, "up" if up else "down"))


def vlan_at_port(leaf, vlan, there):
    run(
        leaf,
        "bridge vlan %s vid %d dev %s" % ("add" if there else "del", vlan, ES_PORT),
    )


def said_goodbye(tgen, reflectors=REFLECTORS, vlans=VLANS):
    "A check: leaf2 has the goodbye of leaf1 for each of the VLANs over these reflectors."

    def check():
        for vni in vlans:
            found = paths(tgen.gears["leaf2"], vni, LO["leaf1"])
            for name in reflectors:
                words = [p.get("goodbye") for (by, _), p in found.items() if by == name]
                if words != [True]:
                    return "VNI %d by %s: %s" % (vni, name, words)
        return None

    return check


@pytest.mark.parametrize("nodes", [2, 3])
def test_port_goes_down(tgen, nodes):
    "The port of the forwarder loses its link, and comes back."
    leaf1 = tgen.gears["leaf1"]
    enable(tgen.gears["leaf3"], nodes == 3)
    with Frames(tgen) as frames:
        within(20, frames.open_at("leaf1"), "leaf1 forwards")
        said = WordsOfVlans(tgen, "leaf1")
        link(leaf1, False)
        within(20, frames.open_at("leaf2"), "leaf2 forwards")
        time.sleep(2)
        words = said.so_far()
        link(leaf1, True)
        within(30, frames.open_at("leaf1"), "leaf1 is back")
    frames.one_forwarder(ONE_HANDOVER)
    # one goodbye for each VLAN and the withdrawal behind it
    for vlan in VLANS:
        assert [w[1] for w in words[vlan]] == ["goodbye", "gone"], (vlan, words[vlan])
        assert words[vlan][1][0] - words[vlan][0][0] > 0.5, (vlan, words[vlan])


def test_disabled(tgen):
    "The segment of the forwarder is disabled and enabled."
    leaf1 = tgen.gears["leaf1"]
    with Frames(tgen) as frames:
        within(20, frames.open_at("leaf1"), "leaf1 forwards")
        enable(leaf1, False)
        within(20, frames.open_at("leaf2"), "leaf2 forwards")
        time.sleep(2)
        enable(leaf1, True)
        within(30, frames.open_at("leaf1"), "leaf1 is back")
    frames.one_forwarder(ONE_HANDOVER)


def test_port_is_back_while_disabled(tgen):
    "The port of a disabled segment goes down and comes up: nothing is said again."
    leaf1 = tgen.gears["leaf1"]
    with Frames(tgen) as frames:
        within(20, frames.open_at("leaf1"), "leaf1 forwards")
        said = WordsOfVlans(tgen, "leaf1")
        enable(leaf1, False)
        link(leaf1, False)
        time.sleep(0.5)
        link(leaf1, True)
        within(20, frames.open_at("leaf2"), "leaf2 forwards")
        time.sleep(4)
        words = said.so_far()
    frames.one_forwarder(ONE_HANDOVER)
    for vlan in VLANS:
        assert [w[1] for w in words[vlan]] == ["goodbye", "gone"], (vlan, words[vlan])


@pytest.mark.parametrize(
    "away, dark",
    # one that is back before leaf2 has it waits for its own routes to be heard
    [(0.3, GONE + 2 * ONE_HANDOVER), (6, ONE_HANDOVER)],
    ids=["within-the-second", "behind-it"],
)
def test_vlan_leaves_and_returns(tgen, away, dark):
    "One VLAN leaves the port of the forwarder, the others stay where they are."
    leaf1, vlan = tgen.gears["leaf1"], VLANS[0]
    try:
        with Frames(tgen, vlans=VLANS[:4]) as frames:
            within(20, frames.open_at("leaf1"), "leaf1 forwards")
            vlan_at_port(leaf1, vlan, False)
            time.sleep(away)
            vlan_at_port(leaf1, vlan, True)
            within(30, frames.open_at("leaf1"), "leaf1 has it again")
            time.sleep(1)
    finally:
        vlan_at_port(leaf1, vlan, True)
    frames.one_forwarder(dark)
    others = {at: took for at, took in frames.dark().items() if at != vlan}
    assert max(others.values()) < 0.2, others


def test_goodbye_by_one_reflector_alone(tgen):
    "rr2 stands and still says that leaf1 is open, with the number that is over."
    leaf1, rr2 = tgen.gears["leaf1"], tgen.gears["rr2"]
    with Frames(tgen) as frames:
        within(20, frames.open_at("leaf1"), "leaf1 forwards")
        with Held(rr2, "bgpd"):
            link(leaf1, False)
            within(8, frames.open_at("leaf2"), "leaf2 forwards")
        time.sleep(2)
        link(leaf1, True)
        within(30, frames.open_at("leaf1"), "leaf1 is back")
    frames.one_forwarder(ONE_HANDOVER)


def test_bgpd_starts_behind_a_goodbye_that_stands(tgen):
    """rr2 stands with the goodbye of leaf1, whose bgpd starts anew behind it and opens the
    VLANs. That goodbye says nothing of the new life: leaf2 asks and is answered."""
    leaf1, leaf2, rr2 = (tgen.gears[name] for name in ("leaf1", "leaf2", "rr2"))
    with Frames(tgen) as frames:
        within(20, frames.open_at("leaf1"), "leaf1 forwards")
        link(leaf1, False)
        # one of them: it is out for a second, and to ask for each takes longer
        last = said_goodbye(tgen, vlans=VLANS[-1:])
        within(1, last, "both reflectors have the goodbye", wait=0.02)
        with Held(rr2, "bgpd"):
            end(tgen, "leaf1", "bgpd")
            link(leaf1, True)
            begin(tgen, "leaf1", "bgpd")
            within(20, frames.open_at("leaf1"), "leaf1 is back")
            merge(leaf2, **{"df-election": {"preference": 400}})
            stays(3, said_goodbye(tgen, ("rr2",)), "rr2 has the goodbye still")
            within(8, frames.open_at("leaf2"), "leaf2 forwards")
        time.sleep(1)
    assert not frames.two_open(), str(frames)


def test_zebra_starts_without_the_vlan(tgen):
    """No zebra is there when a VLAN leaves the port, and the next one does not know of it.
    leaf1 has not seen it closed and says no goodbye."""
    leaf1, vlan = tgen.gears["leaf1"], VLANS[0]
    try:
        with Frames(tgen, vlans=(vlan,), every=5) as frames:
            within(20, frames.open_at("leaf1"), "leaf1 forwards")
            said = WordsOfVlans(tgen, "leaf1")
            end(tgen, "leaf1", "zebra")
            vlan_at_port(leaf1, vlan, False)
            begin(tgen, "leaf1", "zebra")
            within(60, frames.open_at("leaf2"), "leaf2 forwards")
            words = said.so_far()[vlan]
    finally:
        vlan_at_port(leaf1, vlan, True)
    assert not frames.two_open(), str(frames)
    assert words[-1][1] == "gone", words
    assert "goodbye" not in [w[1] for w in words], words


def test_zebra_starts_without_a_vlan_that_is_gone(tgen):
    """The segment of leaf1 is disabled and all its routes are gone. No zebra is there when
    a VLAN leaves the port, and the next one looks for long at the others: the segment is
    enabled, and their routes come back. That of the VLAN that left does not."""
    leaf1, left = tgen.gears["leaf1"], VLANS[0]
    said = WordsOfVlans(tgen, "leaf1")

    def last_word(vlans, gone):
        def check():
            last = {vlan: words[-1:] for vlan, words in said.so_far().items()}
            wrong = [
                (vlan, last[vlan])
                for vlan in vlans
                if not last[vlan] or (last[vlan][0][1] == "gone") != gone
            ]
            return wrong or None

        return check

    enable(leaf1, False)
    within(20, last_word(VLANS, True), "the routes of leaf1 are gone")
    came = len(said.so_far()[left])
    try:
        end(tgen, "leaf1", "zebra")
        vlan_at_port(leaf1, left, False)
        enable(leaf1, True)
        with Unseen(leaf1):
            begin(tgen, "leaf1", "zebra")
            within(60, last_word(VLANS[1:], False), "the others are back")
        time.sleep(2)
        words = said.so_far()[left]
    finally:
        vlan_at_port(leaf1, left, True)
    assert len(words) == came, words


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
