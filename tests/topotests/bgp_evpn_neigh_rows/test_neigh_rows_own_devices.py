#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
VNI 100 gets another VLAN on a leaf where it has a VXLAN device of its own.

As the case of the same name of test_neigh_rows_svi.py, where one device
carries both VNIs. Here the VLAN of the VNI is the port's untagged one, and it
changes in one step: no message says that the old VLAN has no VNI. hm is on a
segment of both leaves and sends through leaf2, so leaf1 has synchronized rows
for it on vlan100. No row there has a mark of zebra's after the change.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../bgp_evpn_irb_mh"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.topogen import get_topogen

from irb_mh_common import (
    VNIS,
    check_bgp_up,
    configure,
    expect,
    mode2_dataplane,
    start,
)
from irb_edge_common import LEAF_LO
from neigh_rows_segment import VNI, check_no_mark, everybody_speaks

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

OTHER_VLAN = 150


def dataplane(leaf):
    "On leaf1 a device for each VNI in place of the one for both."
    mode2_dataplane(leaf)
    if leaf.name != "leaf1":
        return
    leaf.cmd_raises("ip link del vxlan0")
    for vni in VNIS:
        dev = "vxlan%d" % vni
        for cmd in (
            "ip link add %s type vxlan id %d dstport 4789 local %s nolearning"
            % (dev, vni, LEAF_LO["leaf1"]),
            "ip link set %s master bridge addrgenmode none" % dev,
            "bridge link set dev %s learning off neigh_suppress on" % dev,
            "bridge vlan del vid 1 dev %s" % dev,
            "bridge vlan add vid %d dev %s pvid untagged" % (vni, dev),
            "ip link set %s up" % dev,
        ):
            leaf.cmd_raises(cmd)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, dataplane)


def teardown_module(_mod):
    get_topogen().stop_topology()


def test_vni_gets_another_vlan():
    "See the module's description."
    tgen = get_topogen()
    leaf1 = tgen.gears["leaf1"]
    expect(check_bgp_up, tgen, count=60)
    configure(tgen, 2)
    everybody_speaks(tgen)
    leaf1.cmd_raises("bridge vlan add vid %d dev bridge self" % OTHER_VLAN)
    leaf1.cmd_raises(
        "bridge vlan add vid %d dev vxlan%d pvid untagged" % (OTHER_VLAN, VNI)
    )
    expect(check_no_mark, leaf1, count=20)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
