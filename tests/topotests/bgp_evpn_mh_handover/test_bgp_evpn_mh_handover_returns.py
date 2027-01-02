#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
bgpd of a node comes back and one of its neighbors stays away. The node has to wait for
the first routes, and for the end of its graceful restart. Until it can open, another
node of the segment serves: it takes no role by its Ethernet Segment route before that.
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
    AbsentNeighbor,
    Unmarked,
    begin,
    end,
    graceful,
    leaf1_forwards,
    said_of_segment,
    says_open,
)
from handover_frames import Frames
from handover_lab import LO, MEMBERS, handover, lab, merge, sessions, within

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab(request)


@pytest.fixture(autouse=True)
def start(tgen):
    leaf1_forwards(tgen)


class Restarter:
    "The leaf restarts gracefully during the with block, or not."

    def __init__(self, tgen, leaf, restarts):
        self.tgen, self.leaf, self.restarts = tgen, leaf, restarts

    def __enter__(self):
        if self.restarts:
            graceful(self.leaf, True)
            within(60, sessions(self.tgen), "the sessions with graceful restart")
            within(60, says_open(self.tgen, "leaf1"), "leaf1 has the VLANs again")
        return self

    def __exit__(self, *_):
        if self.restarts:
            graceful(self.leaf, False)


@pytest.mark.parametrize("restarts", [False, True], ids=["no-gr", "gr"])
def test_a_node_of_ours_serves_meanwhile(tgen, restarts):
    """leaf1 comes back 3 s behind its end. leaf2 is asked for the VLANs when leaf1 can
    open them, and has them until then."""
    leaf1 = tgen.gears["leaf1"]
    with Restarter(tgen, leaf1, restarts), AbsentNeighbor(leaf1):
        with Frames(tgen) as frames:
            within(20, frames.open_at("leaf1"), "leaf1 forwards")
            end(tgen, "leaf1", "bgpd")
            time.sleep(3)
            begin(tgen, "leaf1", "bgpd")
            within(180, frames.open_at("leaf1"), "leaf1 is back")
        # bgpd is away for 3 s, it starts, and its sessions come up
        frames.one_forwarder(3 + 10 if restarts else GONE + 2 * ONE_HANDOVER)


def opens(leaf, vni):
    "A check: the leaf says that it is open."

    def check():
        said = (handover(leaf, vni) or {}).get("says", {}).get("primary")
        return None if said else "%s says %s of VNI %d" % (leaf.name, said, vni)

    return check


# With modulo rr1 keeps the route from before over a graceful restart, until the table of
# leaf1 has ended its wait: there is no word that takes the role out of it.
@pytest.mark.parametrize(
    "restarts, algorithm",
    [(False, "preference"), (True, "preference"), (False, "modulo")],
    ids=["no-gr-preference", "gr-preference", "no-gr-modulo"],
)
def test_a_node_without_the_mark_serves_meanwhile(tgen, restarts, algorithm):
    """The other node closes as soon as leaf1 wins by its Ethernet Segment route, for it
    knows of no question. So that route is out when only the 3 s behind it are left."""
    leaf1 = tgen.gears["leaf1"]
    # by modulo leaf1 has the lowest address, and so each third or fourth VLAN
    vni = 12
    for name in MEMBERS:
        merge(tgen.gears[name], **{"df-election": {"algorithm": algorithm}})
    said = (250, 2) if algorithm == "preference" else (0, 0)
    takes = (2, 300) if algorithm == "preference" else (0, 0)
    try:
        with Unmarked(tgen, *said):
            if restarts:
                graceful(leaf1, True)
            within(60, sessions(tgen), "the sessions")
            with AbsentNeighbor(leaf1):
                within(60, opens(leaf1, vni), "leaf1 is open")
                end(tgen, "leaf1", "bgpd")
                time.sleep(3)
                mark = tgen.peers["peer1"].mark(LO["rr1"])
                began = time.time()
                begin(tgen, "leaf1", "bgpd")
                within(180, opens(leaf1, vni), "leaf1 is open again", wait=0.1)
                opened = time.time()
                time.sleep(1)
                history = said_of_segment(tgen, "leaf1", mark)
    finally:
        if restarts:
            graceful(leaf1, False)
        for name in MEMBERS:
            merge(tgen.gears[name], **{"df-election": {"algorithm": "preference"}})
    says = [(when, words) for when, what, words in history if what == "es"]
    # the one from before a graceful restart stands until there is another word
    if restarts:
        says.insert(0, (began, takes))
    since = None
    for when, words in says:
        if words != takes:
            since = None
        elif since is None:
            since = when
    assert since, "no Ethernet Segment route with %s: %s" % (takes, says)
    dark = opened - since
    assert dark < GONE + 1.5, "the role was taken %.1f s in front of the opening" % dark


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
