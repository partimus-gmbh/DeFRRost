#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The multicast group that a single VXLAN device has for one of its VNIs is a row
of the device's own table. zebra has the group in its record of the device for
as long as the kernel has the row, also when the device leaves its bridge.

leaf2 of bgp_evpn_owned_macs has the bridge br5 beside "bridge", with the
device "svd", which carries VNI 500 of a bridge domain for VLAN 500. The
mapping of a VLAN to its VNI goes when a port leaves its bridge, and the record
of the VNI with it.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../bgp_evpn_owned_macs"))
sys.path.append(os.path.join(CWD, "../bgp_evpn_irb_edge"))

# pylint: disable=C0413,W0611
from lib.topolog import logger

from owned_macs_common import (
    LEAF_LO,
    ROOT,
    check_ready,
    edit_ok,
    expect,
    running,
    services,
    setup_module,
    teardown_module,
    vpls,
)

GROUP = "239.1.1.5"
OTHER = "239.1.1.6"
NONE = "0.0.0.0"


def vni_record(leaf):
    "zebra's record of VNI 500 of svd, None if there is none."
    out = leaf.vtysh_cmd("show interface svd json", isjson=True)
    return out.get("svd", {}).get("vxlanId", {}).get("500")


def check_group(leaf, group):
    "The record of the device and the bridge domain have this group."
    record = vni_record(leaf)
    domain = leaf.vtysh_cmd("show evpn vni 500 json", isjson=True)
    got = ((record or {}).get("mcastGroup"), domain.get("mcastGroup", NONE))
    if got == (group, group):
        return None
    return "%s: VNI 500 of svd: %s, %s, expected the group %s" % (
        leaf.name,
        record,
        domain,
        group,
    )


def check_vlan_gone(leaf):
    record = vni_record(leaf)
    return None if record is None else "%s: svd still has %s" % (leaf.name, record)


def group_row(leaf, what, group):
    leaf.cmd_raises(
        "bridge fdb %s 00:00:00:00:00:00 dev svd dst %s src_vni 500 via lo"
        % (what, group)
    )


def into_bridge(leaf):
    for cmd in (
        "ip link set svd master br5",
        "bridge link set dev svd vlan_tunnel on learning off",
        "bridge vlan add dev svd vid 500",
        "bridge vlan add dev svd vid 500 tunnel_info id 500",
    ):
        leaf.cmd_raises(cmd)


def test_evpn_convergence():
    tgen = running()
    leaf = tgen.gears["leaf2"]

    expect(check_ready, tgen)
    for cmd in (
        "ip link add br5 type bridge stp_state 0 vlan_filtering 1"
        " vlan_default_pvid 0 mcast_snooping 0",
        "ip link set br5 addrgenmode none up",
        "ip link add svd type vxlan external dstport 4795 local %s nolearning"
        % LEAF_LO["leaf2"],
        "ip link set svd addrgenmode none up",
    ):
        leaf.cmd_raises(cmd)
    into_bridge(leaf)
    edit_ok(leaf, "merge", ROOT, services(vpls(500)))
    expect(check_group, leaf, NONE)


def test_group_comes_and_goes():
    "The record follows the row while the device is in its bridge."
    leaf = running().gears["leaf2"]

    group_row(leaf, "append", GROUP)
    expect(check_group, leaf, GROUP)
    group_row(leaf, "del", GROUP)
    expect(check_group, leaf, NONE)


def test_group_goes_outside_the_bridge():
    """The device leaves its bridge, and then its group goes: it is not in the
    record of the device in its bridge again."""
    leaf = running().gears["leaf2"]

    group_row(leaf, "append", GROUP)
    expect(check_group, leaf, GROUP)
    leaf.cmd_raises("ip link set svd nomaster")
    expect(check_vlan_gone, leaf)
    group_row(leaf, "del", GROUP)
    into_bridge(leaf)
    expect(check_group, leaf, NONE)


def test_group_changes_outside_the_bridge():
    "It gets another one there, and has that one afterwards."
    leaf = running().gears["leaf2"]

    group_row(leaf, "append", GROUP)
    expect(check_group, leaf, GROUP)
    leaf.cmd_raises("ip link set svd nomaster")
    group_row(leaf, "del", GROUP)
    group_row(leaf, "append", OTHER)
    logger.info("svd outside its bridge: %s", vni_record(leaf))
    into_bridge(leaf)
    expect(check_group, leaf, OTHER)
