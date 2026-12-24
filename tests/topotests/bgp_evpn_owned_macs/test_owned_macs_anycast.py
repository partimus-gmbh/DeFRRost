#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
One anycast MAC for all gateways of a fabric, and a leaf that is the gateway
of one bridge domain and has another on layer 2 only.

In its layer 2 bridge domain leaf1 has to send the frames for the gateway to
leaf2, the gateway there, though a device of leaf1 has the same MAC in the
other bridge domain: to leaf2 alone, and also where unknown destinations are
not flooded.
"""

import os
import sys

from scapy.all import rdpcap
from scapy.layers.inet import ICMP, IP
from scapy.layers.l2 import Ether
from scapy.layers.vxlan import VXLAN

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.scapy_capture import start_capture, stop_capture
from lib.topolog import logger

# pylint: disable=W0611
from owned_macs_common import (
    ANYCAST_MAC,
    LEAF_LO,
    VPLS,
    bd,
    check_bgp_mac,
    check_installed,
    check_ready,
    edit_ok,
    expect,
    fdb_rows,
    refused,
    running,
    set_leaf,
    setup_module,
    teardown_module,
    vip,
    zebra_mac,
)

FLOODING = "domain[name=dc]/evpn/flooding"
PINGS = 20


def frames_to_gateway(tgen, name):
    """h1 sends PINGS echo requests to its gateway, whose MAC it knows. Returns
    how many were answered, how many of them leaf1 sent out of the port of the
    host beside h1, and how many to each leaf. The port and not the host: the
    switch between the two learns the gateway's MAC and keeps frames back."""
    leaf1, h1 = tgen.gears["leaf1"], tgen.gears["h1"]
    beside_path = os.path.join(tgen.logdir, "%s-beside.pcap" % name)
    fabric_path = os.path.join(tgen.logdir, "%s-fabric.pcap" % name)
    h1.cmd_raises("ip neigh replace %s lladdr %s dev h1-eth0" % (vip(200), ANYCAST_MAC))
    echo = "ether dst %s and icmp" % ANYCAST_MAC
    beside_proc = start_capture(leaf1, "leaf1-eth2", beside_path, echo)
    fabric_proc = start_capture(leaf1, "leaf1-eth0", fabric_path, "udp port 4789")
    try:
        out = h1.run("ping -c %d -i 0.2 -W 1 %s" % (PINGS, vip(200)))
    finally:
        stop_capture(leaf1, beside_proc, beside_path)
        stop_capture(leaf1, fabric_proc, fabric_path)
    answered = out.count("bytes from %s" % vip(200))
    beside = len(rdpcap(beside_path))
    copies = {leaf: 0 for leaf in LEAF_LO if leaf != "leaf1"}
    for p in rdpcap(fabric_path):
        if not p.haslayer(VXLAN) or not p[VXLAN].payload.haslayer(ICMP):
            continue
        for leaf in copies:
            if (
                p[IP].dst == LEAF_LO[leaf]
                and p[VXLAN].payload[Ether].dst == ANYCAST_MAC
            ):
                copies[leaf] += 1
    logger.info(
        "%s: %d sent, %d answered, %d out of the port beside, copies %s, rows %s",
        name,
        PINGS,
        answered,
        beside,
        copies,
        fdb_rows(leaf1, ANYCAST_MAC),
    )
    return answered, beside, copies


def test_evpn_convergence():
    tgen = running()
    expect(check_ready, tgen)


def test_anycast_mac_of_another_domain():
    """leaf1 installs leaf2's route of the gateway MAC in bridge domain 200, on
    the VXLAN device, and counts no refusal. In its own bridge domain 100 the
    MAC stays its gateway's."""
    tgen = running()
    leaf1 = tgen.gears["leaf1"]
    expect(check_bgp_mac, leaf1, 200, ANYCAST_MAC, LEAF_LO["leaf2"])
    expect(check_installed, leaf1, 200, ANYCAST_MAC, static=True, count=10)
    assert refused(leaf1, 200) == 0
    own = zebra_mac(leaf1, 100, ANYCAST_MAC) or {}
    assert own.get("type") == "local" and own.get("irb"), own


def test_frames_to_the_gateway_go_to_it_alone():
    """Every frame h1 sends to its gateway goes to leaf2, once. leaf3 and the
    port of the host beside h1 get none."""
    tgen = running()
    expect(check_bgp_mac, tgen.gears["leaf1"], 200, ANYCAST_MAC, LEAF_LO["leaf2"])
    answered, beside, copies = frames_to_gateway(tgen, "flooding")
    assert answered == PINGS
    assert copies["leaf2"] == PINGS, copies
    assert (beside, copies["leaf3"]) == (0, 0), "frames for the gateway were flooded"


def test_gateway_is_reached_without_flooding():
    """leaf1 floods nothing to its peers in bridge domain 200: h1 still reaches
    its gateway."""
    tgen = running()
    leaf1 = tgen.gears["leaf1"]
    expect(check_bgp_mac, leaf1, 200, ANYCAST_MAC, LEAF_LO["leaf2"])

    def floods(want):
        rows = [
            r for r in fdb_rows(leaf1, "00:00:00:00:00:00") if r.get("src_vni") == 200
        ]
        if bool(rows) == want:
            return None
        return "leaf1 vni 200: flood rows %s" % rows

    expect(floods, True)
    set_leaf(leaf1, 200, FLOODING, "disable")
    try:
        expect(floods, False)
        answered, _, copies = frames_to_gateway(tgen, "no-flooding")
        assert copies["leaf3"] == 0, copies
        assert answered == PINGS, "h1 lost its gateway, copies %s" % copies
    finally:
        edit_ok(
            leaf1, "remove", VPLS.format(bd(200)) + "/domain[name='dc']/evpn/flooding"
        )
        expect(floods, True)
