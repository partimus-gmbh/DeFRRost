# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Symmetric IRB between the leaves of irb_edge_common.py: the L3VNI 4000 of
t10 on VLAN 4000 of vxlan0, its SVI vlan4000 with the leaf's own MAC (the
Router's MAC), and the checks of the host routes and of the VNI the hosts'
packets travel in.
"""

import os

from scapy.all import rdpcap
from scapy.layers.inet import ICMP, IP
from scapy.layers.inet6 import ICMPv6EchoReply, ICMPv6EchoRequest, IPv6
from scapy.layers.vxlan import VXLAN

from lib.scapy_capture import start_capture, stop_capture
from lib.topogen import get_topogen
from lib.topolog import logger

from irb_edge_common import HOSTS, LEAF_LO, add_svi, host_mac, vni_map

L3VNI = 4000
# the MAC of vlan4000, the Router's MAC
SYS_MAC = {"leaf1": "02:be:ef:00:01:a0", "leaf2": "02:be:ef:00:02:a0"}
PEER = {"leaf1": "leaf2", "leaf2": "leaf1"}


def l3vni_dataplane(leaf):
    "VLAN 4000 of vxlan0 for the L3VNI, its SVI, and ARP suppression."
    vni_map(leaf, L3VNI)
    leaf.cmd_raises("bridge vlan add vid %d dev bridge self" % L3VNI)
    add_svi(leaf, L3VNI, SYS_MAC[leaf.name])
    leaf.cmd_raises("bridge link set dev vxlan0 neigh_suppress on")


def host_of(leaf):
    return next(h for h, v in HOSTS.items() if v["leaf"] == leaf)


def check_l3vni(leaf):
    "bgpd has L3VNI 4000 in the kernel, both L2VNIs linked to it."
    out = leaf.vtysh_cmd("show bgp l2vpn evpn vni %d json" % L3VNI, isjson=True)
    if out.get("inKernel") != "True" or sorted(out.get("l2Vnis", [])) != [100, 200]:
        return "%s L3VNI %d: %s" % (leaf.name, L3VNI, out)
    if out.get("rmac") != SYS_MAC[leaf.name]:
        return "%s L3VNI %d Router's MAC: %s" % (leaf.name, L3VNI, out)
    return None


def check_local_host(leaf, host):
    "zebra has host as a local entry of its VNI with its MAC."
    h = HOSTS[host.name]
    out = leaf.vtysh_cmd("show evpn arp-cache vni %d json" % h["vni"], isjson=True)
    n = out.get(h["ip"])
    if not n or n.get("type") != "local" or n.get("mac") != host_mac(host):
        return "%s vni %d %s: %s" % (leaf.name, h["vni"], h["ip"], n)
    return None


def check_host_route(leaf, host):
    """leaf has host's /32 in t10 from BGP, through the host's leaf over
    vlan4000 (the L3VNI), and zebra has the remote host in the host's VNI
    towards that leaf."""
    h = HOSTS[host.name]
    vtep = LEAF_LO[h["leaf"]]
    prefix = h["ip"] + "/32"
    out = leaf.vtysh_cmd("show ip route vrf t10 %s json" % prefix, isjson=True)
    routes = [r for r in out.get(prefix, []) if r.get("selected")]
    if not routes or routes[0].get("protocol") != "bgp":
        return "%s: no selected BGP route %s in t10: %s" % (leaf.name, prefix, out)
    hops = [(n.get("ip"), n.get("interfaceName")) for n in routes[0]["nexthops"]]
    if hops != [(vtep, "vlan%d" % L3VNI)]:
        return "%s: %s via %s, expected %s on vlan%d" % (
            leaf.name,
            prefix,
            hops,
            vtep,
            L3VNI,
        )
    out = leaf.vtysh_cmd("show evpn arp-cache vni %d json" % h["vni"], isjson=True)
    n = out.get(h["ip"])
    if not n or n.get("type") != "remote" or n.get("remoteVtep") != vtep:
        return "%s vni %d %s: %s, expected remote at %s" % (
            leaf.name,
            h["vni"],
            h["ip"],
            n,
            vtep,
        )
    return None


class VxlanCapture:
    """ICMP, and the echo messages of ICMPv6, inside VXLAN on a leaf's
    underlay port, from now until stop()."""

    count = 0

    def __init__(self, leaf):
        VxlanCapture.count += 1
        self.node = leaf
        self.path = os.path.join(
            get_topogen().logdir, "vxlan-%s-%d.pcap" % (leaf.name, VxlanCapture.count)
        )
        self.proc = start_capture(
            leaf, "%s-eth0" % leaf.name, self.path, "udp port 4789"
        )

    def stop(self):
        "[(vni, icmp type, inner source, inner destination)] seen."
        stop_capture(self.node, self.proc, self.path)
        out = []
        for p in rdpcap(self.path):
            if not p.haslayer(VXLAN):
                continue
            inner = p[VXLAN]
            for layer, ip in (
                (ICMP, IP),
                (ICMPv6EchoRequest, IPv6),
                (ICMPv6EchoReply, IPv6),
            ):
                if inner.haslayer(layer):
                    out.append(
                        (inner.vni, inner[layer].type, inner[ip].src, inner[ip].dst)
                    )
        logger.info("%s: ICMP in VXLAN: %s", self.node.name, out)
        return out


def check_vnis(seen, src, dst, icmp_type, vni):
    "Every packet src to dst of icmp_type in seen went in vni, at least one."
    got = [s[0] for s in seen if s[1:] == (icmp_type, src, dst)]
    assert got, "no ICMP type %d %s > %s inside VXLAN: %s" % (icmp_type, src, dst, seen)
    assert set(got) == {vni}, "ICMP type %d %s > %s went in VNI %s, expected %d" % (
        icmp_type,
        src,
        dst,
        sorted(set(got)),
        vni,
    )
