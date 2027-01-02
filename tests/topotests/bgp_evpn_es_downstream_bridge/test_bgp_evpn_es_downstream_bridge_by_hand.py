#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The ruler of the switch below two leaves, without FRR.

No daemon runs. The kernel floods each VLAN by static entries to the other two
leaves, over IPv4 and over IPv6. With the VLANs open at both leaves the ruler
has to count each returned frame, with one leaf closed by hand none. Only then
does a zero of it say something in test_bgp_evpn_es_downstream_bridge.py.
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.topogen import Topogen

from downstream import (
    ADDRESS,
    ES_PORT,
    FAR,
    LEAVES,
    MANY,
    MANY_HOSTS,
    SENDER,
    TRUNK,
    VLANS,
    Ruler,
    build_topo,
    check_sound,
    close_by_hand,
    host_setup,
    leaf_setup,
    open_by_hand,
    run,
)
from leaves import macs_at, many_hosts, say

pytestmark = [pytest.mark.evpn]


@pytest.fixture(scope="module", params=("ipv4", "ipv6"))
def tgen(request):
    "The topology with a flood list by hand, VXLAN over the family."
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    for name in LEAVES:
        leaf = tgen.gears[name]
        leaf_setup(leaf, request.param)
        address = ADDRESS[request.param][name]
        extra = "/64 nodad" if ":" in address else "/24"
        run(leaf, "ip addr add %s%s dev %s-eth0" % (address, extra, name))
        for vlan in VLANS:
            for peer in LEAVES:
                if peer != name:
                    run(
                        leaf,
                        "bridge fdb append 00:00:00:00:00:00 dev vxlan%d dst %s"
                        % (vlan, ADDRESS[request.param][peer]),
                    )
    host_setup(tgen)
    for name in LEAVES:
        for peer in LEAVES:
            # the underlay's neighbors are there before the first frame
            if peer != name:
                target = ADDRESS[request.param][peer]
                run(tgen.gears[name], "ping -c 1 -w 20 %s" % target)
    yield tgen
    tgen.stop_topology()


def test_open_at_both_leaves(tgen):
    """Each frame of h1 returns by leaf1 and by leaf2, and the ruler has all.
    The frames of the other hosts come to the switch by both leaves."""
    for leaf in TRUNK:
        open_by_hand(tgen.gears[leaf])
    with Ruler(tgen) as ruler:
        ruler.passes("the first returned frame")
        ruler.passes("the ruler ends at once when a frame has returned")
        assert ruler.events(), "no frame returned with two open ports"
    check_sound(ruler)
    sent = ruler.sent("h1")
    assert sent > 0
    assert ruler.returned == 2 * sent, "%d sent: %s" % (sent, ruler)
    assert ruler.twice > 0, str(ruler)
    assert {e["port"] for e in ruler.events()} == set(TRUNK.values())
    assert {e["vlan"] for e in ruler.events()} == set(VLANS)


@pytest.mark.parametrize("closed", sorted(TRUNK))
def test_closed_at_one_leaf(tgen, closed):
    "No frame returns, and h3 gets each frame of h1 once."
    for leaf in TRUNK:
        open_by_hand(tgen.gears[leaf])
    close_by_hand(tgen.gears[closed])
    with Ruler(tgen) as ruler:
        ruler.passes("the other leaf forwards", frames=500)
    check_sound(ruler)
    assert ruler.returned == 0, str(ruler)
    assert ruler.twice == 0, str(ruler)
    assert ruler.arrived("h1") == ruler.sent("h1"), str(ruler)


def test_a_thousand_frames_teach_the_switch(tgen):
    """One frame from each of a thousand hosts out of a leaf's port, 10,000 a
    second, and the switch has all of them there: what bounds a loop at the switch
    does not hold them back."""
    hosts = many_hosts()
    count = macs_at(tgen, hosts)
    for leaf in sorted(TRUNK):
        for other in TRUNK:
            open_by_hand(tgen.gears[other])
            if other != leaf:
                close_by_hand(tgen.gears[other])
        began = time.monotonic()
        say(
            tgen, leaf, ES_PORT, SENDER[FAR], MANY, VLANS, macs=MANY_HOSTS, interval=0.1
        )
        there, took = count(leaf), time.monotonic() - began
        assert there == len(hosts), "%d of %d by %s" % (there, len(hosts), leaf)
        assert took < 1, "%.2f s by %s" % (took, leaf)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
