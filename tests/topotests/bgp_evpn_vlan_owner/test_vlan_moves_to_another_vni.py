#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A VLAN of leaf1's bridge moves from VNI 100 to VNI 200, which have a VXLAN
device each. h1 is in the VLAN, and after the move leaf1 has it in VNI 200:
its MAC and its address, here and at the peers. That holds when the device of
VNI 100 leaves the VLAN first, and when the one of VNI 200 joins it first and
both are on it for a moment.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.topogen import get_topogen

from vlan_owner_common import (
    VLAN,
    check_host_address,
    check_host_mac,
    check_l2vni,
    join,
    leave,
    make_bridge,
    make_vxlan,
    tenant_vrf,
)
from irb_edge_common import (
    add_svi,
    addr,
    base_dataplane,
    expect,
    host_ports,
    ping,
    start,
    unique_mac,
    vip,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

OLD, NEW, OTHER_VLAN = 100, 200, 200


def dataplane(leaf):
    "leaf2 has one VXLAN device for both VNIs, leaf1 one for each."
    if leaf.name == "leaf2":
        base_dataplane(leaf)
        host_ports(leaf)
        return
    tenant_vrf(leaf)
    make_bridge(leaf)
    leaf.cmd_raises("bridge vlan add vid %d dev bridge self" % OTHER_VLAN)
    svi = add_svi(leaf, VLAN, unique_mac("leaf1", VLAN))
    addr(leaf, svi, vip(VLAN) + "/24")
    leaf.cmd_raises(
        "bridge fdb replace %s dev bridge vlan %d self local"
        % (unique_mac("leaf1", VLAN), VLAN)
    )
    devices(leaf)


def devices(leaf):
    make_vxlan(leaf, OLD, VLAN)
    make_vxlan(leaf, NEW, OTHER_VLAN)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, dataplane)


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    # each test puts back what it changed: one that failed stops none after it
    return get_topogen()


def host_is_in(tgen, vni):
    "h1 speaks, and leaf1 has it in vni."
    expect(ping, tgen.gears["h1"], vip(VLAN))
    expect(check_host_mac, tgen, vni)
    expect(check_host_address, tgen, vni)


def forget_host(leaf):
    "What leaf's kernel knows of h1 goes, as after its ageing time."
    leaf.cmd("bridge fdb flush dev leaf1-eth1 master dynamic")
    leaf.cmd("ip neigh flush dev vlan%d" % VLAN)


def test_convergence():
    tgen = _tgen()
    expect(check_l2vni, tgen, OLD, NEW, count=60)
    host_is_in(tgen, OLD)


@pytest.mark.parametrize("first", ["old leaves first", "new joins first"])
def test_vlan_moves(first):
    """VLAN 100 is VNI 200's now. leaf1's kernel forgets h1, and h1 speaks:
    it is learned in VNI 200."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    leave(leaf1, NEW, OTHER_VLAN)
    if first == "new joins first":
        join(leaf1, NEW, VLAN)
        leave(leaf1, OLD, VLAN)
    else:
        leave(leaf1, OLD, VLAN)
        join(leaf1, NEW, VLAN)
    try:
        forget_host(leaf1)
        host_is_in(tgen, NEW)
    finally:
        for vni in (OLD, NEW):
            leaf1.cmd_raises("ip link del vxlan%d" % vni)
        devices(leaf1)
        forget_host(leaf1)
        expect(check_l2vni, tgen, OLD, NEW, count=60)
    host_is_in(tgen, OLD)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
