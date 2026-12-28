#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A trunk with 4,000 VLANs to each of two leaves, half of them open at each. All of them
change hands at once, or the half of a leaf that fails. No VLAN is open at both leaves,
and how long one may be dark has a limit: for each VLAN by the filters of the ports, and
in some of them by frames. See handover_site.py for who has which VLAN.
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest

from handover_events import GONE
from handover_frames import Frames
from handover_lab import VLANS, run, within
from handover_many import grow
from handover_rows import Rows
from handover_site import PAIR, Site, lab_of_two

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

ALL = tuple(range(VLANS[0], VLANS[0] + 4000))
# the frames are in these, one of each host every 20 ms
SOME = ALL[::100]
# how long a VLAN is dark when all of them move, by daemons with a sanitizer
LIMIT = 5


@pytest.fixture(scope="module")
def site(request):
    "Setup/Teardown the environment, all VLANs are there and the leaves share them."
    for tgen in lab_of_two(request):
        grow(tgen, ALL[len(VLANS) :])
        site = Site(tgen, ALL)
        site.share()
        want = site.want(SOME + ALL[-1:])
        within(600, site.says(want), "the leaves share the VLANs", wait=5)
        yield site


def traffic(tgen):
    return Frames(tgen, vlans=SOME, every=0.5)


def one_leaf_each(rows, record_property, what, limit):
    "No VLAN was open at both leaves, and none was closed at both for limit seconds."
    sure, unknown = rows.both_open(ALL)
    dark = rows.dark(ALL)
    longest = max(dark.values())
    text = "%d of %d VLANs open at both, %d not known, dark for at most %.3f s"
    text %= (len(sure), len(ALL), len(unknown), longest)
    record_property(what, text)
    topotest.logger.info("MEASURED %s: %s", what, text)
    assert not sure, "open at both leaves: %s" % dict(list(sure.items())[:10])
    assert not unknown, "which leaf was first is not known: %s" % unknown[:10]
    assert longest < limit, "dark for %.3f s" % longest


def test_all_vlans_move(site, record_property):
    "A new order of the preferences and the old one: 4,000 VLANs move each time."
    with Rows(site.tgen, PAIR) as rows, traffic(site.tgen) as frames:
        within(60, frames.open_at(site.want(SOME)), "the leaves share the VLANs")
        for preference in (400, 200):
            site.set("leaf2", preference=preference, **site.shared)
            within(60, frames.open_at(site.want(SOME)), "leaf2 has %d" % preference)
            time.sleep(5)
    record_property("4,000 VLANs move", str(frames))
    one_leaf_each(rows, record_property, "the filters", LIMIT)
    frames.one_forwarder(LIMIT)


def test_the_port_of_a_leaf_fails(site, record_property):
    "leaf1 loses its link to the switch, and the 2,000 VLANs that it had move."
    leaf1 = site.tgen.gears["leaf1"]
    try:
        with Rows(site.tgen, PAIR) as rows, traffic(site.tgen) as frames:
            within(60, frames.open_at(site.want(SOME)), "the leaves share the VLANs")
            run(leaf1, "ip link set leaf1-eth1 down")
            within(60, frames.open_at("leaf2"), "leaf2 has all VLANs")
            time.sleep(5)
            run(leaf1, "ip link set leaf1-eth1 up")
            within(120, frames.open_at(site.want(SOME)), "leaf1 has its half again")
            time.sleep(5)
        record_property("2,000 VLANs of a leaf that fails", str(frames))
        one_leaf_each(rows, record_property, "the filters", GONE + LIMIT)
        frames.one_forwarder(GONE + LIMIT)
    finally:
        run(leaf1, "ip link set leaf1-eth1 up")


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
