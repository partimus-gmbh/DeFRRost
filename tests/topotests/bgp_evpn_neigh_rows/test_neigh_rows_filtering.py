#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The bridge of a leaf ends to filter by VLAN, and begins again.

Without filtering the SVI of an instance is the bridge itself, with it the
bridge's VLAN device. The switch changes it at once, and no device goes down or
up. The topology is that of bgp_evpn_irb_mh in its second mode. leaf1 has a
VXLAN device for VNI 100 alone, as without filtering the bridge leads to one
instance. h2 and hx are behind leaf2: after each switch their remote rows, IPv4
and IPv6, are on the SVI of now, and none of zebra's is on the one before.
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
    check_bgp_up,
    configure,
    expect,
    mode2_dataplane,
    ping,
    start,
    vip,
    vip6,
)
from irb_edge_common import LEAF_LO, host_mac
from neigh_rows_common import check_rows
from neigh_rows_segment import (
    SVI,
    VNI,
    check_no_mark,
    everybody_speaks,
    hosts_rows,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

BRIDGE = "bridge"
# h2 takes them while leaf1's bridge does not filter
NEW_IP = "10.0.100.22"
NEW_IP6 = "2001:db8:100::22"


def dataplane(leaf):
    "On leaf1 a device for VNI 100 in place of the one for both VNIs."
    mode2_dataplane(leaf)
    if leaf.name != "leaf1":
        return
    dev = "vxlan%d" % VNI
    for cmd in (
        "ip link del vxlan0",
        "ip link add %s type vxlan id %d dstport 4789 local %s nolearning"
        % (dev, VNI, LEAF_LO["leaf1"]),
        "ip link set %s master %s addrgenmode none" % (dev, BRIDGE),
        "bridge link set dev %s learning off neigh_suppress on" % dev,
        "bridge vlan del vid 1 dev %s" % dev,
        "bridge vlan add vid %d dev %s pvid untagged" % (VNI, dev),
        "ip link set %s up" % dev,
    ):
        leaf.cmd_raises(cmd)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, dataplane)


def teardown_module(_mod):
    get_topogen().stop_topology()


def filtering(leaf, on):
    leaf.cmd_raises("ip link set %s type bridge vlan_filtering %d" % (BRIDGE, on))


def test_convergence():
    tgen = get_topogen()
    expect(check_bgp_up, tgen, count=60)
    configure(tgen, 2)
    everybody_speaks(tgen)


def test_filtering_ends():
    "The rows of the VLAN device go to the bridge."
    tgen = get_topogen()
    leaf1 = tgen.gears["leaf1"]
    filtering(leaf1, False)
    try:
        expect(check_rows, leaf1, hosts_rows(tgen, "h2", "hx"), BRIDGE, count=20)
        expect(check_no_mark, leaf1, SVI, count=20)
    finally:
        filtering(leaf1, True)


def test_filtering_begins():
    """The rows of the bridge go to the VLAN device. h2 has got two more
    addresses before, their rows were never on another device."""
    tgen = get_topogen()
    leaf1, h2 = tgen.gears["leaf1"], tgen.gears["h2"]
    want = {ip: ("remote", host_mac(h2)) for ip in (NEW_IP, NEW_IP6)}
    filtering(leaf1, False)
    try:
        h2.cmd_raises("ip addr add %s/24 dev h2-eth0" % NEW_IP)
        h2.cmd_raises("ip -6 addr add %s/64 dev h2-eth0 nodad" % NEW_IP6)
        expect(ping, h2, "-I %s %s" % (NEW_IP, vip(VNI)))
        expect(ping, h2, "-I %s %s" % (NEW_IP6, vip6(VNI)))
        expect(check_rows, leaf1, want, BRIDGE)
    finally:
        filtering(leaf1, True)
    want.update(hosts_rows(tgen, "h2", "hx"))
    expect(check_rows, leaf1, want, SVI, count=20)
    expect(check_no_mark, leaf1, BRIDGE, count=20)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
