#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Hosts of two subnets behind two leaves reach each other through the
anycast gateways and the L3VNI (symmetric IRB, RFC 9135 4.2): the leaf of
the sender routes into the IP-VRF and over VXLAN with the L3VNI to the
leaf of the receiver, which routes into the receiver's subnet. The port of
the old bgp_evpn_anycast_macvlan suite (VyOS) to the fork's IRB sets.

Standard layout of irb_edge_common.py on both leaves, VNI 100 in mode 2
(vlan100 unique, anycast set on macvlan gw100), VNI 200 in mode 1 (anycast
on vlan200), both in VRF t10. t10 is an EVPN VRF with L3VNI 4000 on VLAN
4000 of vxlan0, its SVI vlan4000 carries the leaf's own MAC (the Router's
MAC). ARP suppression is on. h1 sits behind leaf1 in VLAN 100, h2 behind
leaf2 in VLAN 200.

Both leaves have both subnets, so traffic could also go asymmetrically,
bridged in the receiver's VNI. The host routes (/32) in t10 decide: they
point at the other leaf over vlan4000, and the captures on the underlay
show in which VNI the packets travel.
"""

import os
import sys

import pytest
from scapy.all import rdpcap
from scapy.layers.inet import ICMP, IP
from scapy.layers.vxlan import VXLAN

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.scapy_capture import start_capture, stop_capture
from lib.topogen import get_topogen
from lib.topolog import logger

from irb_edge_common import (
    HOSTS,
    LEAF_LO,
    LEAVES,
    ROOT,
    add_svi,
    check_std,
    check_vteps,
    config,
    edit_ok,
    expect,
    host_mac,
    host_ports,
    ping,
    start,
    std_dataplane,
    std_services,
    vip,
    vni_map,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    ),
]

L3VNI = 4000
# the MAC of vlan4000, the Router's MAC
SYS_MAC = {"leaf1": "02:be:ef:00:01:a0", "leaf2": "02:be:ef:00:02:a0"}
PEER = {"leaf1": "leaf2", "leaf2": "leaf1"}


def dataplane(leaf):
    std_dataplane(leaf)
    vni_map(leaf, L3VNI)
    leaf.cmd_raises("bridge vlan add vid %d dev bridge self" % L3VNI)
    add_svi(leaf, L3VNI, SYS_MAC[leaf.name])
    leaf.cmd_raises("bridge link set dev vxlan0 neigh_suppress on")
    host_ports(leaf)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, dataplane)


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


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
    "ICMP inside VXLAN on a leaf's underlay port, from now until stop()."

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
            if p.haslayer(VXLAN) and p.haslayer(ICMP):
                inner = p[VXLAN]
                out.append((inner.vni, inner[ICMP].type, inner[IP].src, inner[IP].dst))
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


#
# tests
#


def test_evpn_convergence():
    """Both leaves see each other as remote VTEP on both L2VNIs, and t10 is
    an EVPN VRF with L3VNI 4000 on both."""
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)
    for leaf in LEAVES:
        node = tgen.gears[leaf]
        config(node, "configure terminal\nvrf t10\n vni %d\nexit-vrf\n" % L3VNI)
        config(
            node,
            "configure terminal\nrouter bgp 65000 vrf t10\n"
            " address-family l2vpn evpn\n exit-address-family\n",
        )
    for leaf in LEAVES:
        expect(check_l3vni, tgen.gears[leaf], count=60)


def test_config():
    "Both leaves take the standard IRB configuration and send its routes."
    tgen = _tgen()
    for leaf in LEAVES:
        edit_ok(tgen.gears[leaf], "merge", ROOT, std_services(leaf))
    for leaf in LEAVES:
        expect(check_std, tgen, leaf, only_irb=True)


def test_host_routes():
    """Each host is a local entry on its leaf, and the other leaf has it
    as a /32 in t10 over the L3VNI and as a remote entry of its VNI."""
    tgen = _tgen()
    for leaf in LEAVES:
        host = tgen.gears[host_of(leaf)]
        host.run("ip neigh flush dev %s-eth0" % host.name)
        expect(ping, host, vip(HOSTS[host.name]["vni"]))
        expect(check_local_host, tgen.gears[leaf], host)
    for leaf in LEAVES:
        expect(check_host_route, tgen.gears[leaf], tgen.gears[host_of(PEER[leaf])])


def test_routed_symmetric():
    """h1 and h2 ping each other. Each request and each reply crosses the
    fabric in the L3VNI, none in an L2VNI: the sender's leaf routed it
    into t10, the receiver's leaf out of it."""
    tgen = _tgen()
    h1, h2 = tgen.gears["h1"], tgen.gears["h2"]
    ip1, ip2 = HOSTS["h1"]["ip"], HOSTS["h2"]["ip"]
    expect(ping, h1, ip2)
    caps = {leaf: VxlanCapture(tgen.gears[leaf]) for leaf in LEAVES}
    for _ in range(3):
        assert ping(h1, ip2) is None, "h1 lost a ping to h2"
        assert ping(h2, ip1) is None, "h2 lost a ping to h1"
    seen = {leaf: cap.stop() for leaf, cap in caps.items()}
    # what leaf2 receives from leaf1 and leaf1 from leaf2
    for src, dst, leaf in ((ip1, ip2, "leaf2"), (ip2, ip1, "leaf1")):
        check_vnis(seen[leaf], src, dst, 8, L3VNI)
        check_vnis(seen[leaf], dst, src, 0, L3VNI)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
