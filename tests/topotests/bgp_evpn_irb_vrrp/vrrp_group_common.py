# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A group of vrrpd on the SVI of a gateway, next to the vrrp sets of
frr-services, for the modules that check which of them has a macvlan.
"""

from lib.mgmt_edit import config

from vrrp_common import SVI, VNI, VRRP_MODE, add_macvlan, protodown, vrrpd_router
from vrrp_mac_common import NeighCapture, group_mac

VRID = 10
GROUP_MAC = {fam: group_mac(fam, VRID) for fam in ("ipv4", "ipv6")}
GROUP_DEV = "cl10"
GROUP_IP = "10.0.%d.99" % VNI
GROUP_IP6 = "2001:db8:%d::99" % VNI


def group(node, priority, ifname=SVI, family="ipv4"):
    "The group on ifname of node at priority, with one address of family."
    ip = "ip %s" % GROUP_IP if family == "ipv4" else "ipv6 %s" % GROUP_IP6
    lines = ["vrrp %d" % VRID, "vrrp %d priority %d" % (VRID, priority)]
    lines.append("vrrp %d %s" % (VRID, ip))
    config(
        node,
        "\n ".join(["configure terminal\ninterface %s" % ifname] + lines) + "\n",
    )


def no_group(node, ifname=SVI):
    config(node, "configure terminal\ninterface %s\n no vrrp %d\n" % (ifname, VRID))


def group_device(node):
    "The group's macvlan on the SVI, with the address the operator puts there."
    add_macvlan(node, GROUP_DEV, SVI, GROUP_MAC["ipv4"], mode=VRRP_MODE)
    node.cmd_raises("ip addr add %s/32 dev %s" % (GROUP_IP, GROUP_DEV))


def group_instance(node, ifname=SVI, family="ipv4"):
    "The group's instance of family in vrrpd, {} without one."
    vr = vrrpd_router(node, VRID, ifname, services=False) or {}
    return vr.get("v4" if family == "ipv4" else "v6", {})


def check_group(node, status, dev=GROUP_DEV, ifname=SVI, family="ipv4"):
    "The group's instance of family has status on the device dev."
    inst = group_instance(node, ifname, family)
    if inst.get("status") != status or (inst.get("interface") or None) != dev:
        return "%s %s: the group's %s instance is %s on %s, expected %s on %s" % (
            node.name,
            ifname,
            family,
            inst.get("status"),
            inst.get("interface"),
            status,
            dev,
        )
    return None


def check_group_down(node, dev=GROUP_DEV):
    "dev is protodown in the kernel and in zebra, whoever asked for it."
    kernel, zebra, reason = protodown(node, dev)
    if not kernel or zebra != "on":
        return "%s %s: kernel %s, zebra %s %s, expected protodown" % (
            node.name,
            dev,
            kernel,
            zebra,
            reason,
        )
    return None


def arp_replies(host, ip):
    "The Ethernet sources of the ARP replies host gets to one resolution of ip."
    dev = "%s-eth0" % host.name
    host.cmd("ip neigh flush dev %s" % dev)
    cap = NeighCapture(host, dev)
    host.cmd("ping -c 1 -w 1 %s" % ip)
    arps, _ = cap.stop()
    return [src for src, _, psrc in arps if psrc == ip]
