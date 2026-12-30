#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A stop of all daemons is asked for at the leaf that forwards. While they still run zebra
closes the VLANs of its segment and bgpd says goodbye for each: another leaf opens at once
and not 3 s later, and no VLAN is open at two leaves. See handover_lab.py for the nodes.
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.common_config import stop_router_daemons
from lib.stop_script import ask, is_there, segments_leave

from handover_events import (
    Unseen,
    WordsOfVlans,
    begin,
    leaf1_forwards,
    said_of_segment,
)
from handover_frames import Frames
from handover_lab import MEMBERS, lab, merge, stays, within

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

DAEMONS = ["bgpd", "staticd", "zebra", "mgmtd"]
MODES = pytest.mark.parametrize("mode", ["single-active", "port-active"])
# with a sanitizer: with three nodes the last two elect one of them first
DARK = 1.0


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment"
    yield from lab(request)


def _nodes_are(tgen, mode, count):
    "count leaves have the segment, and leaf1 forwards."
    for name in MEMBERS:
        merge(tgen.gears[name], **{"mode": mode, "admin-state": "enable"})
    leaf1_forwards(tgen)
    for name in MEMBERS[count:]:
        merge(tgen.gears[name], **{"admin-state": "disable"})
    tgen.gears["leaf1"].vtysh_cmd("write memory")


def _file_is(leaf, there):
    "A check: the script would find the file, or it would not."
    return lambda: None if is_there(leaf) == there else "the file: %s" % (not there)


def _words(said):
    return {word for of in said.so_far().values() for _, word in of}


@pytest.mark.parametrize("nodes", [2, 3])
@MODES
def test_another_leaf_opens_at_once(tgen, mode, nodes, record_property):
    leaf1 = tgen.gears["leaf1"]
    _nodes_are(tgen, mode, nodes)
    within(10, _file_is(leaf1, True), "zebra has something to give up")
    try:
        with Frames(tgen) as frames:
            within(60, frames.open_at("leaf1"), "leaf1 forwards")
            said = WordsOfVlans(tgen, "leaf1")
            asked = time.time()
            told = segments_leave(leaf1)
            words = said.so_far()
            failed = stop_router_daemons(tgen, "leaf1", DAEMONS)
            assert not failed, failed
            within(20, frames.open_at("leaf2"), "leaf2 forwards")
            time.sleep(4)
    finally:
        tgen.ended.update(("leaf1", daemon) for daemon in DAEMONS)
        begin(tgen, "leaf1", *DAEMONS)
    gone = [when - asked for of in words.values() for when, w in of if w == "gone"]
    record_property("stop", "%s; given up %s ms, withdrawn %s" % (frames, told, gone))
    assert told != "never"
    # each VLAN had its goodbye and its withdrawal while bgpd ran
    assert words, "bgpd says something of each VLAN"
    assert all(
        [w for _, w in of] == ["goodbye", "gone"] for of in words.values()
    ), words
    frames.one_forwarder(DARK)


@MODES
def test_no_stop_comes(tgen, mode):
    "The script dies behind its request: the leaf has its segment back 10 s later."
    leaf1 = tgen.gears["leaf1"]
    _nodes_are(tgen, mode, 2)
    within(10, _file_is(leaf1, True), "zebra has something to give up")
    with Frames(tgen) as frames:
        within(60, frames.open_at("leaf1"), "leaf1 forwards")
        asked = time.monotonic()
        ask(leaf1)
        within(5, _file_is(leaf1, False), "all is given up")
        within(5, frames.open_at("leaf2"), "leaf2 forwards")
        assert time.monotonic() - asked < 5
        # it does not come back for the script while the segments are given up
        stays(3, _file_is(leaf1, False), "nobody waits any more")
        within(40, frames.open_at("leaf1"), "leaf1 forwards again")
        assert time.monotonic() - asked > 9.5
    assert not frames.two_open(), frames
    within(10, _file_is(leaf1, True), "the next stop asks again")


def test_a_port_that_stays_open(tgen):
    """
    Somebody else's filter lets all frames pass in front of zebra's: the VLANs are open
    whatever zebra does. So the segment stays announced, and nobody opens beside this leaf.
    """
    leaf1 = tgen.gears["leaf1"]
    _nodes_are(tgen, "single-active", 2)
    within(10, _file_is(leaf1, True), "zebra has something to give up")
    said = WordsOfVlans(tgen, "leaf1")
    with Unseen(leaf1):
        ask(leaf1)
        # longer than the 3 s that bgpd waits for a port that is down
        stays(6, _file_is(leaf1, True), "the script finds that it is not given up")
        assert not _words(said) & {"goodbye", "gone"}, _words(said)
        assert not said_of_segment(tgen, "leaf1", said.mark)
    within(4, _file_is(leaf1, False), "seen closed, it is given up")
