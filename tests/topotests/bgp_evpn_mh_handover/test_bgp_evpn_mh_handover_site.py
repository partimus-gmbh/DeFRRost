#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Two leaves share the VLANs of the switch below them, each forwards some of them, and
frames run in all VLANs and both ways while the leaves change: their settings, a VLAN
that one of them alone has, the uplinks of one, a leaf that dies and comes back.

See handover_lab.py for the picture and handover_site.py for who has which VLAN.
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import config, edits_ok

from handover_events import GONE, ONE_HANDOVER, begin, end
from handover_frames import TRUNK, Frames
from handover_lab import ES_PORT, VLANS, run, sessions, within
from handover_site import PAIR, Site, lab_of_two

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

# of a session in handover_lab.py
HOLD = 30
# a VLAN that does not move: what a busy machine takes from it, far below the 3 s of a
# leaf that has to wait
UNTOUCHED = 1.0
CHANGES = 100


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab_of_two(request)


@pytest.fixture(name="site")
def fixture_site(tgen):
    "All runs, and the two leaves share the VLANs."
    site = Site(tgen)
    site.share()
    within(60, site.says(site.want()), "the leaves share the VLANs")
    return site


def traffic(tgen, vlans=VLANS):
    "Each VLAN has a frame of each host every 10 ms."
    return Frames(tgen, vlans=vlans, every=0.5)


def carriers(tgen):
    "How often the link of each trunk has changed at the switch."
    path = "/sys/class/net/%s/carrier_changes"
    return {
        TRUNK[port]: int(tgen.gears["sw"].cmd_raises("cat " + path % port))
        for port in ("sw-eth0", "sw-eth1")
    }


def untouched(frames, vlans):
    "These VLANs were served all the time."
    dark = {vlan: frames.dark()[vlan] for vlan in vlans}
    assert max(dark.values(), default=0) < UNTOUCHED, "they were dark: %s" % dark


def test_a_hundred_changes(tgen, site, record_property):
    """A new order of the preferences, a hundred times: each time all VLANs move, half of
    them to leaf1 and half to leaf2. No frame comes twice, and no link goes down."""
    links = carriers(tgen)
    changes = (("leaf2", 400), ("leaf2", 200), ("leaf1", 50), ("leaf1", 300))
    with traffic(tgen) as frames:
        before = site.want()
        within(20, frames.open_at(before), "the leaves share the VLANs")
        for number in range(CHANGES):
            name, preference = changes[number % len(changes)]
            site.set(name, preference=preference, **site.shared)
            want = site.want()
            assert all(want[vlan] != before[vlan] for vlan in VLANS), want
            within(20, frames.open_at(want), "change %d" % (number + 1))
            before = want
    record_property("a hundred changes", str(frames))
    # each of them by an answer: a leaf that gets none waits for 3 s
    frames.one_forwarder(GONE)
    assert carriers(tgen) == links, "a link of the switch went down"


@pytest.mark.parametrize("algorithm", ("modulo", "hrw", "lowest-preference"))
def test_another_algorithm(tgen, site, algorithm):
    """The leaves get it one after the other, and then the one of before. In between they
    say different ones, and both go by modulo."""
    links = carriers(tgen)
    with traffic(tgen) as frames:
        within(20, frames.open_at(site.want()), "the leaves share the VLANs")
        for election in ({"algorithm": algorithm}, site.shared):
            for name in PAIR:
                site.set(name, **election)
                within(20, frames.open_at(site.want()), "%s has %s" % (name, election))
    frames.one_forwarder(ONE_HANDOVER)
    assert carriers(tgen) == links, "a link of the switch went down"


#
# a VLAN that one leaf alone has
#


def tag(node, port, vlan, on=True):
    run(node, "bridge vlan %s vid %d dev %s" % ("add" if on else "del", vlan, port))


@pytest.mark.parametrize("vlan", (15, 25), ids=("wins", "loses"))
def test_vlan_of_one_leaf_comes_to_the_other(tgen, site, vlan):
    """leaf1 lacks a VLAN at its port and gets it while leaf2 serves it: it has the better
    claim to the one VLAN and not to the other. Then the VLAN leaves leaf1 again."""
    leaf1 = tgen.gears["leaf1"]
    shared = site.want()
    alone = dict(shared)
    alone[vlan] = "leaf2"
    others = [other for other in VLANS if other != vlan]
    tag(leaf1, ES_PORT, vlan, False)
    try:
        with traffic(tgen) as frames:
            within(20, frames.open_at(alone), "leaf2 serves the VLAN")
        with traffic(tgen) as frames:
            within(20, frames.open_at(alone), "leaf2 serves the VLAN")
            tag(leaf1, ES_PORT, vlan)
            within(20, site.says({vlan: shared[vlan]}), "both have the VLAN")
            within(20, frames.open_at(shared), "the VLAN is where it belongs")
            time.sleep(2)
        frames.one_forwarder(ONE_HANDOVER)
        untouched(frames, others if shared[vlan] == "leaf1" else VLANS)
        with traffic(tgen) as frames:
            within(20, frames.open_at(shared), "the VLAN is where it belongs")
            tag(leaf1, ES_PORT, vlan, False)
            within(20, frames.open_at(alone), "leaf2 serves the VLAN again")
            time.sleep(2)
        frames.one_forwarder(GONE + ONE_HANDOVER)
        untouched(frames, others if shared[vlan] == "leaf1" else VLANS)
    finally:
        tag(leaf1, ES_PORT, vlan)


NEW = VLANS[-1] + 1


def service(node, on):
    "The bridge domain of the VLAN NEW, in the kernel and in the configuration."
    port = ES_PORT if node.name in PAIR else node.name + "-eth1"
    path = "/frr-services:services/vpls[name='bd%d']" % NEW
    if not on:
        edits_ok(node, [("remove", path, None)])
        for device in (port, "vxlan0"):
            tag(node, device, NEW, False)
        return
    tag(node, "vxlan0", NEW)
    run(node, "bridge vlan add vid %d dev vxlan0 tunnel_info id %d" % (NEW, NEW))
    tag(node, port, NEW)
    domain = {"name": "dc", "evpn": {"vni": NEW}}
    data = {"frr-services:vpls": [{"name": "bd%d" % NEW, "domain": [domain]}]}
    edits_ok(node, [("merge", path, data)])


@pytest.mark.parametrize("first", PAIR)
def test_new_vlan_on_one_leaf_first(tgen, site, first):
    """A VLAN is new at the site: one leaf has its bridge domain some seconds before the
    other one. leaf1 forwards it in the end."""
    second = "leaf2" if first == "leaf1" else "leaf1"
    vlans = VLANS + (NEW,)
    shared = site.want(vlans)
    alone = dict(shared)
    alone[NEW] = first
    made = []
    for port in ("sw-eth0", "sw-eth1", "sw-eth3"):
        tag(tgen.gears["sw"], port, NEW)
    try:
        with traffic(tgen, vlans) as frames:
            for name in ("leaf4", first):
                made.append(name)
                service(tgen.gears[name], True)
            within(30, frames.open_at(alone), "%s has the VLAN" % first)
            time.sleep(3)
            made.append(second)
            service(tgen.gears[second], True)
            within(30, site.says({NEW: shared[NEW]}), "both have the VLAN")
            within(20, frames.open_at(shared), "leaf1 has the VLAN")
            time.sleep(4)
        frames.one_forwarder(ONE_HANDOVER)
        untouched(frames, VLANS)
    finally:
        for name in made:
            service(tgen.gears[name], False)
        for port in ("sw-eth0", "sw-eth1", "sw-eth3"):
            tag(tgen.gears["sw"], port, NEW, False)


#
# a leaf that loses the others, or dies
#


def uplink(leaf, on):
    text = "configure terminal\ninterface %s-eth0\n%sevpn mh uplink\nend\n"
    config(leaf, text % (leaf.name, "" if on else "no "))


@pytest.mark.parametrize("tracked", (False, True), ids=("untracked", "tracked"))
def test_all_uplinks_go_and_return(tgen, site, tracked):
    """leaf1 loses its link to the underlay and keeps the one to the switch: no node can
    tell it that leaf2 takes over. It closes before leaf2 opens, also when zebra does not
    follow the uplinks, and the VLANs of leaf2 stay where they are."""
    leaf1 = tgen.gears["leaf1"]
    shared = site.want()
    mine = [vlan for vlan in VLANS if shared[vlan] == "leaf2"]
    uplink(leaf1, tracked)
    try:
        with traffic(tgen) as frames:
            within(20, frames.open_at(shared), "the leaves share the VLANs")
            run(leaf1, "ip link set leaf1-eth0 down")
            within(HOLD + 15, frames.open_at("leaf2"), "leaf2 has all VLANs")
            time.sleep(5)
            run(leaf1, "ip link set leaf1-eth0 up")
            within(60, frames.open_at(shared), "leaf1 is back")
            time.sleep(3)
        frames.one_forwarder(HOLD + GONE + 2 * ONE_HANDOVER)
        untouched(frames, mine)
    finally:
        run(leaf1, "ip link set leaf1-eth0 up")
        uplink(leaf1, False)


@pytest.mark.parametrize(
    "election",
    ({}, {"algorithm": "modulo"}, {"algorithm": "hrw"}, {"non_revertive": True}),
    ids=("preference", "modulo", "hrw", "non-revertive"),
)
def test_leaf_dies_and_returns(tgen, site, election):
    """The port of leaf1 goes and its daemons with it. When it is back it gets the VLANs
    that are its own, one handover each. With non-revertive leaf2 keeps all of them."""
    leaf1 = tgen.gears["leaf1"]
    for name in PAIR:
        site.set(name, **(election or site.shared))
    shared = site.want()
    back = dict.fromkeys(VLANS, "leaf2") if "non_revertive" in election else shared
    mine = [vlan for vlan in VLANS if shared[vlan] == "leaf2"]
    within(30, site.says(shared), "both go by it")
    with traffic(tgen) as frames:
        within(20, frames.open_at(shared), "the leaves go by it")
        run(leaf1, "ip link set leaf1-eth1 down")
        end(tgen, "leaf1", "bgpd", "zebra")
        within(30, frames.open_at("leaf2"), "leaf2 has all VLANs")
    frames.one_forwarder(GONE + ONE_HANDOVER)
    untouched(frames, mine)
    with traffic(tgen) as frames:
        within(20, frames.open_at("leaf2"), "leaf2 has all VLANs")
        begin(tgen, "leaf1", "zebra", "bgpd")
        run(leaf1, "ip link set leaf1-eth1 up")
        within(60, sessions(tgen), "the sessions of the reflectors")
        within(60, site.says(back), "each leaf has its VLANs")
        within(20, frames.open_at(back), "and serves them")
        time.sleep(5)
        still = frames.open_at(back)()
    topotest.logger.info("the return: %s", frames)
    frames.one_forwarder(ONE_HANDOVER)
    assert still is None, still
    untouched(frames, [vlan for vlan in VLANS if back[vlan] == "leaf2"])


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
