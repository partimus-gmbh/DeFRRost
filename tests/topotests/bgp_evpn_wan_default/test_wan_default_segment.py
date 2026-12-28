#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
External firewalls with keepalived, each on an Ethernet segment of both leaves
(all-active multihoming), see wan_default_common.py for the topology. fw1 is the
active one.

Both leaves advertise the floating address with the segment of the active
firewall, and the edge sends to both. A failover moves the address to the other
segment. With one leaf gone the firewalls stay where they are, and what the edge
sends goes to the leaf that is left.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.evpn_segment import segment_ok
from lib.topogen import get_topogen

from wan_default_common import (
    FIREWALLS,
    FLOATING,
    HOLD_TIME,
    KeepalivedPair,
    MASTER_DOWN,
    case_default_route,
    case_handover,
    case_outage,
    case_prefix_routes_stay,
    case_restart,
    firewall_host,
    keepalived,
    leaf_dataplane,
    start,
    stop,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

LEAVES = ("leaf1", "leaf2")
WHERE = {"fw1": ["leaf1", "leaf2"], "fw2": ["leaf1", "leaf2"]}


def _lan(tgen):
    for number, name in enumerate(FIREWALLS, start=1):
        for index, leaf in enumerate(LEAVES):
            tgen.add_link(
                tgen.gears[leaf],
                tgen.gears[name],
                "%s-eth%d" % (leaf, number),
                "%s-eth%d" % (name, index),
            )


def _leaf(leaf):
    for name in FIREWALLS:
        bond, member = name + "-bond", "%s-eth%s" % (leaf.name, name[-1])
        leaf.cmd_raises("ip link add %s type bond mode active-backup miimon 100" % bond)
        leaf.cmd_raises("ip link set %s down" % member)
        leaf.cmd_raises("ip link set %s master %s" % (member, bond))
        leaf.cmd_raises("ip link set %s up" % member)
    leaf_dataplane(leaf, [name + "-bond" for name in FIREWALLS])


def _firewall(node):
    "A bond over the links to the two leaves, a flow stays on one of them."
    node.cmd_raises("ip -4 addr flush dev %s-eth0" % node.name)
    node.cmd_raises("ip link add bond0 type bond mode balance-xor miimon 100")
    for member in (node.name + "-eth0", node.name + "-eth1"):
        node.cmd_raises("ip link set %s down" % member)
        node.cmd_raises("ip link set %s master bond0" % member)
        node.cmd_raises("ip link set %s up" % member)
    node.cmd_raises("ip link set bond0 up")
    firewall_host(node, "bond0")


def setup_module(mod):
    "Sets up the pytest environment"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(mod, LEAVES, _leaf, _lan)
    for name in FIREWALLS:
        _firewall(tgen.gears[name])
    for leaf in LEAVES:
        for name in FIREWALLS:
            esi = "03:44:38:39:ff:ff:01:00:00:0" + name[-1]
            segment_ok(tgen.gears[leaf], name + "-bond", esi, name + "-bond")


def teardown_module(_mod):
    "Teardown the pytest environment"
    stop()


class SegmentPair(KeepalivedPair):
    "The same, each firewall is a host of an Ethernet segment."

    on_segments = True


@pytest.fixture(name="pair", scope="module", params=["vmac", "own-mac"])
def fixture_pair(request):
    "keepalived on both firewalls."
    tgen = get_topogen()
    speakers = {}
    try:
        for name in FIREWALLS:
            speakers[name] = keepalived(
                tgen.gears[name], "bond0", request.param == "vmac"
            )
        yield SegmentPair(tgen, LEAVES, WHERE, speakers)
    finally:
        for speaker in speakers.values():
            speaker.stop()


def test_announced_address(pair):
    """The active firewall has announced the floating address by gratuitous ARP and by
    an unsolicited neighbor advertisement. Both leaves have the neighbor, and that is
    enough to advertise it: nobody in the fabric can send to it before. In the first two
    minutes of zebra it takes until they are over."""
    pair.settled()


@pytest.fixture(name="reached")
def fixture_reached(pair):
    "Both leaves have had an answer of the floating address."
    for leaf in LEAVES:
        for address in FLOATING.values():
            pair.tgen.gears[leaf].cmd("ip vrf exec t10 ping -c 2 -W 1 " + address)
    return pair


def test_default_route(reached):
    case_default_route(reached)


def test_handover(reached, record_property):
    case_handover(reached, record_property, 1)


def test_handover_keeps_the_prefix_routes(reached):
    case_prefix_routes_stay(reached)


def test_firewall_dies(reached, record_property):
    """Both leaves lose the link to the active firewall before the standby has taken
    over. The firewall comes back and takes the address again."""
    cables = [("leaf1", "leaf1-eth1"), ("leaf2", "leaf2-eth1")]
    away, back = ("fw2", MASTER_DOWN + 2), ("fw1", 1)
    case_outage(reached, record_property, "fw1", cables, away, back)


@pytest.mark.parametrize("name", LEAVES)
def test_leaf_goes(reached, record_property, name):
    """A leaf goes without a goodbye: fw1 stays the active firewall and is reached
    through the other leaf. The leaf comes back and is used again."""
    cables = [(name, name + "-eth0", name + "-eth1", name + "-eth2")]
    # the edge learns of it when the session of the leaf runs out
    away, back = ("fw1", HOLD_TIME + 3), ("fw1", 3)
    case_outage(reached, record_property, name, cables, away, back, (name,))


@pytest.mark.parametrize("daemon", ["bgpd", "zebra"])
@pytest.mark.parametrize("name", ["leaf1", "leaf2", "edge"])
def test_restart(reached, record_property, name, daemon):
    case_restart(reached, record_property, name, daemon, 30)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
