#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The leaf that has the VLANs of a single-active segment cannot say or do what it
should: bgpd, zebra or both stand or restart. No other leaf opens a VLAN before that
one has closed it.
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest

from handover_events import (
    GONE,
    ONE_HANDOVER,
    Held,
    begin,
    end,
    leaf1_forwards,
    prefer,
)
from handover_frames import Frames
from handover_lab import ES_PORT, VLANS, lab, run, within

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab(request)


@pytest.fixture(autouse=True)
def start(tgen):
    leaf1_forwards(tgen)


# above the hold time of 30 s
LONG = 45


def test_bgpd_stands(tgen):
    """bgpd of leaf1 stands until the others end its sessions. Its zebra closes the
    VLANs without a word of it, before one of the others opens them."""
    leaf1 = tgen.gears["leaf1"]
    with Frames(tgen) as frames:
        within(20, frames.open_at("leaf1"), "leaf1 forwards")
        with Held(leaf1, "bgpd"):
            within(LONG, frames.open_at("leaf2"), "leaf2 forwards")
            time.sleep(2)
        within(60, frames.open_at("leaf1"), "leaf1 is back")
        time.sleep(2)
    # the hold time of the others and that of leaf1 do not end at once
    frames.one_forwarder(15)


def test_zebra_stands(tgen):
    "zebra of leaf1 reads nothing for 8 s. leaf2 is preferred and waits for it."
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    with Frames(tgen) as frames:
        within(20, frames.open_at("leaf1"), "leaf1 forwards")
        with Held(leaf1, "zebra"):
            prefer(leaf2, 400)
            time.sleep(8)
            still = frames.open_at("leaf1")()
        within(20, frames.open_at("leaf2"), "leaf2 forwards")
    frames.one_forwarder(ONE_HANDOVER)
    assert still is None, still


def test_all_daemons_stand(tgen):
    """bgpd and zebra of leaf1 stand and its kernel goes on. Nobody can close the port
    then: how long two leaves are open is written down. Behind it there is one."""
    leaf1 = tgen.gears["leaf1"]
    with Frames(tgen) as frames:
        within(20, frames.open_at("leaf1"), "leaf1 forwards")
        with Held(leaf1, "bgpd", "zebra"):
            time.sleep(LONG)
        within(60, frames.open_at("leaf1"), "leaf1 is back alone")
    topotest.logger.info("bgpd and zebra stood for %d s: %s", LONG, frames)
    with Frames(tgen) as frames:
        within(20, frames.open_at("leaf1"), "leaf1 forwards")
        time.sleep(5)
    frames.one_forwarder(ONE_HANDOVER)


def test_zebra_restarts_while_it_closes(tgen):
    """zebra of leaf1 ends in front of the word that closes the VLANs. The kernel keeps
    them open until the new zebra has closed them, and leaf2 waits for that."""
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    with Frames(tgen) as frames:
        within(20, frames.open_at("leaf1"), "leaf1 forwards")
        end(tgen, "leaf1", "zebra")
        prefer(leaf2, 400)
        time.sleep(5)
        begin(tgen, "leaf1", "zebra")
        within(60, frames.open_at("leaf2"), "leaf2 forwards")
        time.sleep(2)
    # the port of leaf1 can be closed and opened anew by the new zebra
    frames.one_forwarder(GONE + 2 * ONE_HANDOVER)


def test_vlan_is_back_before_the_look(tgen):
    """A VLAN leaves the port of leaf1 and is back at once, some times, once while
    another leaf takes it over."""
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    again = "; ".join(
        "bridge vlan %s vid %d dev %s" % (what, VLANS[-1], ES_PORT)
        for what in ("del", "add")
    )
    with Frames(tgen) as frames:
        within(20, frames.open_at("leaf1"), "leaf1 forwards")
        for _ in range(5):
            run(leaf1, again)
            time.sleep(1)
        within(30, frames.open_at("leaf1"), "leaf1 forwards on")
        prefer(leaf2, 400)
        run(leaf1, again)
        within(30, frames.open_at("leaf2"), "leaf2 forwards")
        time.sleep(2)
    # it can be a VLAN that went and one that is new each time
    frames.one_forwarder(5 * GONE)


@pytest.mark.parametrize("zebra", ["runs", "is away"])
def test_vlan_leaves_for_good(tgen, zebra):
    """A VLAN leaves the port of leaf1, also while no zebra is there to see it. leaf2 takes
    this one over behind its wait, and the others stay."""
    leaf1 = tgen.gears["leaf1"]
    vlan = VLANS[-1]
    change = "bridge vlan %%s vid %d dev %s" % (vlan, ES_PORT)
    with Frames(tgen, vlans=(vlan,), every=5) as frames:
        within(20, frames.open_at("leaf1"), "leaf1 forwards")
        try:
            if zebra == "is away":
                end(tgen, "leaf1", "zebra")
            run(leaf1, change % "del")
            begin(tgen, "leaf1", "zebra")
            within(60, frames.open_at("leaf2"), "leaf2 forwards")
        finally:
            run(leaf1, change % "add")
        within(60, frames.open_at("leaf1"), "leaf1 has it again")
        time.sleep(2)
    frames.one_forwarder(30 if zebra == "is away" else GONE + ONE_HANDOVER)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
