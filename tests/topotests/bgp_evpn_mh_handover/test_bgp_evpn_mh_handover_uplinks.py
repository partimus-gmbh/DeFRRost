#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A leaf that shares the VLANs of a switch with another one loses its way to the reflectors
and keeps its port. Nothing can tell the other leaf, so it waits until the reflectors give
the first one up: the hold time, or the time in which BFD finds out. The first leaf has to
be closed when the other one opens, also when the two sides find out at different times.

See handover_lab.py for the picture and handover_site.py for who has which VLAN. All
sessions of the reflectors have BFD, see bfd().
"""

import json
import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import config, edits_ok

from handover_events import DEFAULT_BGP, GONE, ONE_HANDOVER
from handover_frames import Frames
from handover_lab import (
    ES_PORT,
    LEAVES,
    LO,
    REFLECTORS,
    VLANS,
    run,
    sessions,
    stays,
    within,
)
from handover_site import PAIR, Site, lab_of_two

pytestmark = [pytest.mark.bfdd, pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

# ms, and the packets that have to be missing
INTERVAL = 300
MISSING = 3
# in which BFD finds out, in seconds
FOUND = INTERVAL * MISSING / 1000
# how much later than the reflectors a leaf may find out, see the manual
LATER = 1.5
# a VLAN that does not move, see test_bgp_evpn_mh_handover_site.py
UNTOUCHED = 1.0


def bfd_with(node, others, **settings):
    "These settings of BFD for its sessions with the others."
    neighbors = [{"address": LO[name], "bfd": settings} for name in others]
    data = {"frr-bgp:bgp": {"neighbor": neighbors}}
    edits_ok(node, [("merge", DEFAULT_BGP, data)])


def bfd(tgen, reflectors=INTERVAL):
    "Both sides send each INTERVAL, or the reflectors less often."
    settings = {
        "enabled": True,
        "detect-multiplier": MISSING,
        "receive-interval": INTERVAL,
    }
    for names, others, transmit in (
        (LEAVES, REFLECTORS, INTERVAL),
        (REFLECTORS, LEAVES, reflectors),
    ):
        settings["transmit-interval"] = transmit
        for name in names:
            bfd_with(tgen.gears[name], others, **settings)


def bfd_up(tgen, reflectors=INTERVAL):
    "A check: each leaf has BFD with both reflectors, at their pace."

    def check():
        for name in LEAVES:
            shown = tgen.gears[name].vtysh_cmd("show bfd peers json", isjson=True)
            up = {
                peer["peer"]: peer.get("remote-transmit-interval")
                for peer in shown or []
                if peer["status"] == "up"
            }
            up = {rr: up.get(LO[rr]) for rr in REFLECTORS}
            if set(up.values()) != {reflectors}:
                return "%s has BFD with %s" % (name, up)
        return None

    return check


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab_of_two(request, "bfdd")


@pytest.fixture(name="site")
def fixture_site(tgen):
    "All runs with BFD, and the two leaves share the VLANs."
    site = Site(tgen)
    site.share()
    bfd(tgen)
    within(60, bfd_up(tgen), "BFD of the leaves")
    within(60, site.says(site.want()), "the leaves share the VLANs")
    return site


def traffic(tgen):
    "Each VLAN has a frame of each host every 10 ms."
    return Frames(tgen, vlans=VLANS, every=0.5)


def untouched(frames, vlans):
    "These VLANs were served all the time."
    dark = {vlan: frames.dark()[vlan] for vlan in vlans}
    assert max(dark.values(), default=0) < UNTOUCHED, "they were dark: %s" % dark


class Lost:
    """Frames between the leaf and the underlay are lost during the with block, and its link
    stays up. hooks: egress is what the leaf sends. other: only those with this address.
    """

    def __init__(self, leaf, hooks=("egress", "ingress"), other=None):
        self.leaf = leaf
        self.hooks = dict.fromkeys(hooks, "protocol all matchall")
        if other:
            for hook, end in (("egress", "dst_ip"), ("ingress", "src_ip")):
                self.hooks[hook] = "protocol ip flower %s %s" % (end, other)

    def __enter__(self):
        device = "%s-eth0" % self.leaf.name
        run(self.leaf, "tc qdisc add dev %s clsact" % device)
        for hook, match in self.hooks.items():
            run(
                self.leaf,
                "tc filter add dev %s %s pref 1 %s action drop" % (device, hook, match),
            )
        return self

    def __exit__(self, *_):
        run(self.leaf, "tc qdisc del dev %s-eth0 clsact" % self.leaf.name)


class LinkDown:
    "The link of the leaf to the underlay is down during the with block."

    def __init__(self, leaf):
        self.leaf = leaf

    def __enter__(self):
        run(self.leaf, "ip link set %s-eth0 down" % self.leaf.name)
        return self

    def __exit__(self, *_):
        run(self.leaf, "ip link set %s-eth0 up" % self.leaf.name)


def uplink(leaf, on):
    text = "configure terminal\ninterface %s-eth0\n%sevpn mh uplink\nend\n"
    config(leaf, text % (leaf.name, "" if on else "no "))


def opened(leaf):
    "The VLANs whose frames the kernel of the leaf lets out to the switch."
    rows = json.loads(leaf.cmd_raises("tc -j filter show dev %s egress" % ES_PORT))
    keys = [row.get("options", {}).get("keys", {}) for row in rows]
    return {key["vlan_id"] for key in keys if "vlan_id" in key}


def taken_over(tgen):
    """A check: leaf2 has all VLANs. No frame tells whether leaf1 is closed by then, for
    those that it lets in get lost, so the filters of both are looked at each time."""
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]

    def check():
        before = opened(leaf1)
        now = opened(leaf2)
        assert not before & now, "open at both: %s" % sorted(before & now)
        return None if now == set(VLANS) else "leaf2 has %s" % sorted(now)

    return check


def goes_and_returns(tgen, site, failure, found):
    """leaf1 has the failure for some time. leaf2 has all VLANs at once when found seconds
    and its wait are over, and never while leaf1 has one open."""
    shared = site.want()
    mine = [vlan for vlan in VLANS if shared[vlan] == "leaf2"]
    with traffic(tgen) as frames:
        within(20, frames.open_at(shared), "the leaves share the VLANs")
        for name in PAIR:
            mine_there = {vlan for vlan in VLANS if shared[vlan] == name}
            assert opened(tgen.gears[name]) == mine_there, name
        with failure:
            within(40, taken_over(tgen), "leaf2 has all VLANs", wait=0.05)
            within(5, frames.open_at("leaf2"), "leaf2 alone serves them")
            time.sleep(3)
        within(60, frames.open_at(shared), "leaf1 is back")
        time.sleep(3)
    frames.one_forwarder(found + GONE + 2 * ONE_HANDOVER)
    untouched(frames, mine)


@pytest.mark.parametrize("tracked", (False, True), ids=("untracked", "tracked"))
def test_link_goes_and_returns(tgen, site, tracked):
    "leaf1 sees that its link is down, with and without zebra following the uplinks."
    leaf1 = tgen.gears["leaf1"]
    uplink(leaf1, tracked)
    try:
        goes_and_returns(tgen, site, LinkDown(leaf1), FOUND)
    finally:
        uplink(leaf1, False)


@pytest.mark.parametrize(
    "hooks",
    (("egress", "ingress"), ("egress",), ("ingress",)),
    ids=("both-ways", "from-the-leaf", "to-the-leaf"),
)
def test_way_is_lost(tgen, site, hooks):
    "The link of leaf1 stays up. BFD alone tells it, and the reflectors."
    goes_and_returns(tgen, site, Lost(tgen.gears["leaf1"], hooks), FOUND)


def test_leaf_finds_out_later(tgen, site):
    """The reflectors send so seldom that leaf1 finds out up to LATER seconds behind them.
    That is within the 3 s that leaf2 waits."""
    reflectors = INTERVAL + int(LATER * 1000 / MISSING)
    bfd(tgen, reflectors)
    within(60, bfd_up(tgen, reflectors), "BFD of the leaves")
    goes_and_returns(tgen, site, Lost(tgen.gears["leaf1"]), FOUND)


def test_one_reflector_is_lost(tgen, site):
    "leaf1 loses one of two reflectors. The other one has its routes, so nothing moves."
    shared = site.want()
    with traffic(tgen) as frames:
        within(20, frames.open_at(shared), "the leaves share the VLANs")
        with Lost(tgen.gears["leaf1"], other=LO["rr1"]):
            within(5, lambda: None if bfd_up(tgen)() else "up", "BFD finds out")
            stays(GONE + 3, frames.open_at(shared), "nothing moves")
        within(60, sessions(tgen), "the sessions of the reflectors")
        time.sleep(3)
    frames.one_forwarder(UNTOUCHED)


def neighbors(tgen, on):
    "leaf1 and leaf2 have a session with each other, with BFD, beside those they have."
    for name, other in (PAIR, PAIR[::-1]):
        leaf = tgen.gears[name]
        if on:
            entry = {"address": LO[other], "remote-as": 65000, "bfd": {"enabled": True}}
            data = {"frr-bgp:bgp": {"neighbor": [entry]}}
            edits_ok(leaf, [("merge", DEFAULT_BGP, data)])
        else:
            path = "%s/neighbor[address='%s']" % (DEFAULT_BGP, LO[other])
            edits_ok(leaf, [("remove", path, None)])


def direct_bfd(tgen, state):
    "A check: BFD of leaf1 with leaf2 is up or down."

    def check():
        shown = tgen.gears["leaf1"].vtysh_cmd("show bfd peers json", isjson=True)
        got = [peer["status"] for peer in shown or [] if peer["peer"] == LO["leaf2"]]
        return None if got == [state] else "BFD with leaf2 is %s" % got

    return check


def test_direct_session_is_lost(tgen, site):
    """The leaves have a session with each other beside the reflectors, and it alone goes.
    The reflectors have the routes of both, so nothing moves."""
    shared = site.want()
    neighbors(tgen, True)
    try:
        within(60, direct_bfd(tgen, "up"), "BFD of the two leaves")
        with traffic(tgen) as frames:
            within(20, frames.open_at(shared), "the leaves share the VLANs")
            with Lost(tgen.gears["leaf1"], other=LO["leaf2"]):
                within(5, direct_bfd(tgen, "down"), "BFD finds out")
                stays(GONE + 3, frames.open_at(shared), "nothing moves")
            time.sleep(3)
        frames.one_forwarder(UNTOUCHED)
        goes_and_returns(tgen, site, Lost(tgen.gears["leaf1"]), FOUND)
    finally:
        neighbors(tgen, False)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
