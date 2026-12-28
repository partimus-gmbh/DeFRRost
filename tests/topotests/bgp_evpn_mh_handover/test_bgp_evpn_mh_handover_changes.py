#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A segment is disabled, gets the other mode, or a preference by which another node wins
that knows of no question. The others hear of it when each VLAN is closed here, and not
before: a node that goes by the election alone may open as soon as it hears.
See handover_lab.py for the picture.
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from handover_events import (
    GONE,
    ONE_HANDOVER,
    Unmarked,
    Unseen,
    leaf1_forwards,
    prefer,
    said_of_segment,
)
from handover_frames import Frames
from handover_lab import LO, lab, merge, segment, within

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab(request)


@pytest.fixture(autouse=True)
def start(tgen):
    leaf1_forwards(tgen)


# what leaf1 closes stays open for so long behind the commit
STAYS_OPEN = 6


def changed_and_not_closed(tgen, frames, change):
    """leaf1 forwards, and cannot close when the commit comes. The words to rr1 up to the
    end of that, the show, and a function for all of the words up to its call."""
    leaf1 = tgen.gears["leaf1"]
    within(20, frames.open_at("leaf1"), "leaf1 forwards")
    mark = tgen.peers["peer1"].mark(LO["rr1"])
    with Unseen(leaf1):
        change()
        time.sleep(STAYS_OPEN)
        shown = segment(leaf1)
        early = said_of_segment(tgen, "leaf1", mark)
    return early, shown, lambda: said_of_segment(tgen, "leaf1", mark)


def enable(leaf, on):
    merge(leaf, **{"admin-state": "enable" if on else "disable"})


def test_disabled_and_enabled(tgen):
    "leaf2 serves behind the end of the routes of leaf1, and gives the VLANs back."
    leaf1 = tgen.gears["leaf1"]
    try:
        with Frames(tgen) as frames:
            within(20, frames.open_at("leaf1"), "leaf1 forwards")
            enable(leaf1, False)
            within(20, frames.open_at("leaf2"), "leaf2 forwards")
            time.sleep(1)
            enable(leaf1, True)
            within(30, frames.open_at("leaf1"), "leaf1 is back")
        frames.one_forwarder(GONE + ONE_HANDOVER)
    finally:
        enable(leaf1, True)


def test_disabled_and_not_closed(tgen):
    "The routes of leaf1 stay for as long as its VLANs are open."
    leaf1 = tgen.gears["leaf1"]
    try:
        with Frames(tgen) as frames:
            early, shown, _ = changed_and_not_closed(
                tgen, frames, lambda: enable(leaf1, False)
            )
            within(20, frames.open_at("leaf2"), "leaf2 forwards")
            time.sleep(1)
        assert not frames.two_open(), str(frames)
        assert not [w for w in early if w[1:] == ("es", None)], early
        assert shown["handover"]["waits"]["for"] == "disable", shown
    finally:
        enable(leaf1, True)


@pytest.mark.parametrize("new", ["all-active", "single-active"])
def test_another_mode_and_not_closed(tgen, new):
    """The word for the new mode comes when each VLAN is closed. As long as the modes
    differ nobody opens beside leaf1."""
    leaf1, leaf2, leaf3 = (tgen.gears[name] for name in ("leaf1", "leaf2", "leaf3"))
    old = "single-active" if new == "all-active" else "all-active"
    single = new == "single-active"
    try:
        # leaf1 is alone, or a second node would close it in front of the change
        for leaf in (leaf2, leaf3):
            enable(leaf, False)
        merge(leaf1, mode=old)
        with Frames(tgen) as frames:
            early, _, later = changed_and_not_closed(
                tgen, frames, lambda: merge(leaf1, mode=new)
            )
            within(30, frames.open_at("leaf1"), "leaf1 forwards again")
            time.sleep(1)
            words = later()
        assert not [w for w in early if w[1:] == ("per-es", single)], early
        assert [w for w in words if w[1:] == ("per-es", single)], words
        # what it said of each VLAN before that is that it is closed
        changed = [w[0] for w in words if w[1:] == ("per-es", single)][0]
        if not single:
            open_still = {}
            for when, what, word in words:
                if what == "per-evi" and when < changed:
                    open_still[word[0]] = bool(word[1] & 2)
            assert not any(open_still.values()), words
    finally:
        merge(leaf1, mode="single-active")
        for leaf in (leaf2, leaf3):
            enable(leaf, True)


def test_worse_preference_toward_a_node_without_the_mark(tgen):
    "The other node opens 3 s behind the new preference, whatever is closed here."
    leaf1 = tgen.gears["leaf1"]
    with Unmarked(tgen, 250):
        with Frames(tgen) as frames:
            early, shown, later = changed_and_not_closed(
                tgen, frames, lambda: prefer(leaf1, 50)
            )
            within(20, frames.open_at(None), "nobody of us forwards")
            time.sleep(1)
            words = later()
        assert not [w for w in early if w[1] == "es"], early
        assert [w for w in words if w[1:] == ("es", (2, 50))], words
        assert shown["handover"]["waits"]["for"] == "preference 50", shown


def test_worse_preference_toward_a_node_of_ours(tgen):
    "leaf2 asks, so the preference is out at once, and leaf1 answers when it has closed."
    leaf1 = tgen.gears["leaf1"]
    with Frames(tgen) as frames:
        early, _, _ = changed_and_not_closed(tgen, frames, lambda: prefer(leaf1, 50))
        within(20, frames.open_at("leaf2"), "leaf2 forwards")
        time.sleep(1)
    assert [w for w in early if w[1:] == ("es", (2, 50))], early
    frames.one_forwarder(ONE_HANDOVER)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
