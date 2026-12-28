#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A thousand VLANs of a single-active segment change hands at once, and the leaf that
gives them up is busy. No VLAN is open at two leaves.
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import edits_ok

from handover_events import Held, leaf1_forwards, prefer
from handover_frames import Frames
from handover_lab import ES_PORT, LEAVES, MEMBERS, VLANS, handover, lab, run, within

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab(request)


# beside those of frr.conf
MORE = tuple(range(VLANS[-1] + 1, VLANS[0] + 1000))


def grow(tgen):
    "Each leaf and the switch have the VLANs MORE too, each with the VNI of its number."
    span = "%d-%d" % (MORE[0], MORE[-1])
    ports = {name: [ES_PORT, "vxlan0"] for name in MEMBERS}
    ports["leaf4"] = ["leaf4-eth1", "vxlan0"]
    ports["sw"] = ["sw-eth%d" % number for number in range(len(MEMBERS) + 1)]
    for name, devices in ports.items():
        node = tgen.gears[name]
        for device in devices:
            run(node, "bridge vlan add vid %s dev %s" % (span, device))
        if name != "sw":
            run(
                node,
                "bridge vlan add vid %s dev vxlan0 tunnel_info id %s" % (span, span),
            )
    edits = [
        (
            "merge",
            "/frr-services:services/vpls[name='bd%d']" % vni,
            {
                "frr-services:vpls": [
                    {
                        "name": "bd%d" % vni,
                        "domain": [{"name": "dc", "evpn": {"vni": vni}}],
                    }
                ]
            },
        )
        for vni in MORE
    ]
    for name in LEAVES:
        # one command line does not hold all of them
        for first in range(0, len(edits), 100):
            edits_ok(tgen.gears[name], edits[first : first + 100])


def all_said(tgen):
    "A check: the last of all VLANs is open at leaf1, and the others know it."

    def check():
        for name in MEMBERS:
            shown = handover(tgen.gears[name], MORE[-1])
            if shown is None:
                return "%s has no VLAN %d" % (name, MORE[-1])
            if shown["says"]["primary"] != (name == "leaf1"):
                return "%s says %s" % (name, shown["says"])
            if len(shown["members"]) != len(MEMBERS) - 1:
                return "%s knows %s" % (name, shown["members"])
        return None

    return check


def test_many_vlans_on_a_loaded_peer(tgen):
    """bgpd of leaf1 stands for some seconds while it should give up 1,000 VLANs. Five of
    them are looked at closely then, and all of them on the way back."""
    leaf1_forwards(tgen)
    grow(tgen)
    within(300, all_said(tgen), "all VLANs are there", wait=2)
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    vlans = VLANS + MORE
    with Frames(tgen, vlans=vlans[::249]) as frames:
        within(60, frames.open_at("leaf1"), "leaf1 forwards")
        prefer(leaf2, 400)
        for _ in range(3):
            with Held(leaf1, "bgpd"):
                time.sleep(2)
            time.sleep(0.2)
        within(120, frames.open_at("leaf2"), "leaf2 forwards")
        time.sleep(2)
    # how long it is dark is a matter of the machine here
    frames.one_forwarder(30)
    with Frames(tgen, vlans=vlans, every=0.5) as frames:
        within(60, frames.open_at("leaf2"), "leaf2 forwards")
        prefer(leaf2, 200)
        within(120, frames.open_at("leaf1"), "leaf1 forwards again")
        time.sleep(2)
    frames.one_forwarder(30)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
