# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
VXLAN devices for one VNI each on a VLAN of leaf1, for the modules of
bgp_evpn_vlan_owner. The topology, the hosts and the routers' configuration
are those of bgp_evpn_irb_edge: leaf1 with h1 in VLAN 100, leaf2, and a spine
that shows what a leaf sends.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../bgp_evpn_irb_edge"))

# pylint: disable=C0413
from irb_edge_common import (
    BRIDGE_AGEING,
    HOSTS,
    LEAF_LO,
    host_mac,
    type2,
    zebra_mac,
)

VLAN = 100
H1_IP = HOSTS["h1"]["ip"]


def tenant_vrf(leaf):
    for cmd in (
        "ip link add t10 type vrf table 10",
        "ip link set t10 up",
        "sysctl -w net.ipv4.ip_forward=1",
        "sysctl -w net.ipv4.conf.all.forwarding=1",
    ):
        leaf.cmd_raises(cmd)


def make_bridge(leaf, filtering=True):
    "The bridge with leaf1's host port, in VLAN 100 where it filters."
    port = "%s-eth1" % leaf.name
    leaf.cmd_raises(
        "ip link add bridge type bridge stp_state 0 vlan_filtering %d"
        " vlan_default_pvid %d mcast_snooping 0 ageing_time %d"
        % (filtering, 0 if filtering else 1, BRIDGE_AGEING)
    )
    leaf.cmd_raises("ip link set bridge addrgenmode none")
    leaf.cmd_raises("ip link set %s master bridge" % port)
    if filtering:
        leaf.cmd_raises("bridge vlan add vid %d dev bridge self" % VLAN)
        leaf.cmd_raises("bridge vlan add vid %d dev %s pvid untagged" % (VLAN, port))
    leaf.cmd_raises("ip link set %s up" % port)
    leaf.cmd_raises("ip link set bridge up")


def make_vxlan(leaf, vni, vlan=None):
    "The device vxlan<vni> of VNI vni in the bridge, untagged in vlan if given."
    dev = "vxlan%d" % vni
    leaf.cmd_raises(
        "ip link add %s type vxlan id %d dstport 4789 local %s nolearning"
        % (dev, vni, LEAF_LO[leaf.name])
    )
    leaf.cmd_raises("ip link set %s master bridge addrgenmode none" % dev)
    leaf.cmd_raises("bridge link set dev %s learning off" % dev)
    if vlan:
        join(leaf, vni, vlan)
    leaf.cmd_raises("ip link set %s up" % dev)


def join(leaf, vni, vlan):
    leaf.cmd_raises("bridge vlan add vid %d dev vxlan%d pvid untagged" % (vlan, vni))


def leave(leaf, vni, vlan):
    leaf.cmd_raises("bridge vlan del vid %d dev vxlan%d" % (vlan, vni))


def check_l2vni(tgen, *vnis):
    "leaf1 and leaf2 have each other as VTEP of the L2 VNIs."
    for name, peer in (("leaf1", "leaf2"), ("leaf2", "leaf1")):
        for vni in vnis:
            cmd = "show evpn vni %d json" % vni
            out = tgen.gears[name].vtysh_cmd(cmd, isjson=True)
            if LEAF_LO[peer] not in str(out.get("remoteVteps", [])):
                return "%s: no VTEP %s in VNI %d: %s" % (name, LEAF_LO[peer], vni, out)
    return None


def check_host_mac(tgen, vni):
    "leaf1 has h1's MAC as a local one of vni, and announces it there."
    leaf1, mac = tgen.gears["leaf1"], host_mac(tgen.gears["h1"])
    m = zebra_mac(leaf1, vni, mac)
    if (m or {}).get("type") != "local":
        return "leaf1: h1's MAC %s is %s in VNI %d" % (mac, m, vni)
    routes = type2(tgen.gears["spine"], leaf1, vni) or {}
    if (mac, None) not in routes:
        return "spine: leaf1's routes in VNI %d are %s, h1 is %s" % (
            vni,
            sorted(routes, key=str),
            mac,
        )
    return None


def check_host_address(tgen, vni):
    "leaf1 announces h1's MAC with its address in vni."
    leaf1, mac = tgen.gears["leaf1"], host_mac(tgen.gears["h1"])
    routes = type2(tgen.gears["spine"], leaf1, vni) or {}
    if (mac, H1_IP) not in routes:
        known = leaf1.vtysh_cmd("show evpn arp-cache vni %d json" % vni, isjson=True)
        return "spine: leaf1's routes in VNI %d are %s, leaf1's addresses there %s" % (
            vni,
            sorted(routes, key=str),
            known,
        )
    return None
