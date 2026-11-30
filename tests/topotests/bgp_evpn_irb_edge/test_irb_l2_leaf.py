#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A leaf without an IRB next to a gateway leaf: the gateway's routes give
the L2 leaf what it needs to serve its hosts. zebra installs them as
neighbor entries on the L2 leaf, ARP suppression answers a host's request
for the gateway from them, with the MAC the gateway uses for the address,
and without suppression the request crosses the fabric and the gateway
answers it, once. The port of the old bgp_evpn_vrrp_gw/test_evpn_vrrp_gw_arp.py
without vrrpd.

leaf1 is the gateway with the standard layout of irb_edge_common.py: VNI
100 in mode 2 (vlan100 with the unique MAC and address, the anycast set on
macvlan gw100 with 00:00:5e:00:01:01), VNI 200 in mode 1 (the shared MAC
and address on vlan200). h1 sits behind leaf1 in VLAN 100.

leaf2 is a pure L2 VTEP: its bridge domains bd100 and bd200 have no IRB.
Its SVIs vlan100 and vlan200 have no address and no VRF, they are there
because zebra installs the remote neighbor entries that ARP suppression
answers from against them. h2 sits behind leaf2 in VLAN 200 (mode 1
gateway), later in VLAN 100 (mode 2 gateway). Both leaves suppress ARP on
vxlan0.

Who answers is told apart by where an ARP is seen: on h2's port (what h2
gets), and inside VXLAN on leaf1's underlay port (what crossed the
fabric).
"""

import os
import sys

import pytest
from scapy.all import rdpcap
from scapy.layers.l2 import ARP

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
    ROOT,
    VMAC4,
    add_svi,
    any_mac,
    base_dataplane,
    check_kernel_neigh,
    check_std,
    check_type2,
    check_vteps,
    edit_ok,
    expect,
    host_ports,
    mode1_devices,
    mode2_devices,
    ping,
    services,
    start,
    std_services,
    unique_ip,
    unique_mac,
    vip,
    vpls,
    zebra_mac,
    zebra_neigh,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# an address in no subnet of the fabric: a ping to it makes h2 resolve
# its default router and nothing else
PHANTOM = "10.0.99.99"
H2_VLAN100 = "10.0.100.20"


def gateways(vni):
    "(address, MAC) of leaf1's IRB routes of vni."
    if vni == 100:
        return [
            (unique_ip("leaf1", 100), unique_mac("leaf1", 100)),
            (vip(100), VMAC4),
        ]
    return [(vip(200), any_mac(200))]


def dataplane(leaf):
    if leaf.name == "leaf1":
        base_dataplane(leaf)
        mode2_devices(leaf, 100)
        mode1_devices(leaf, 200)
    else:
        base_dataplane(leaf)
        for vni in (100, 200):
            add_svi(leaf, vni, unique_mac(leaf.name, vni), vrf=None, addrgen=False)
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


def check_entries(leaf, vni, present=True, entries=None):
    """run_and_expect-compatible: leaf has leaf1's IRB routes of vni (or
    entries, [(ip, mac)]) as remote entries towards leaf1 in zebra and as
    resolved neighbors on its SVI, or none of them."""
    vtep = LEAF_LO["leaf1"]
    for ip, mac in entries or gateways(vni):
        n = zebra_neigh(leaf, vni, ip)
        m = zebra_mac(leaf, vni, mac)
        if not present:
            if n:
                return "%s vni %d: %s still in zebra: %s" % (leaf.name, vni, ip, n)
            r = check_kernel_neigh(leaf, "vlan%d" % vni, ip, present=False)
            if r:
                return r
            continue
        if not n or n.get("type") != "remote" or n.get("mac") != mac:
            return "%s vni %d %s: %s, expected remote %s" % (leaf.name, vni, ip, n, mac)
        if n.get("remoteVtep") != vtep:
            return "%s vni %d %s: %s, expected VTEP %s" % (leaf.name, vni, ip, n, vtep)
        if not m or m.get("type") != "remote" or m.get("remoteVtep") != vtep:
            return "%s vni %d %s: %s, expected remote at %s" % (
                leaf.name,
                vni,
                mac,
                m,
                vtep,
            )
        if not m.get("stickyMac"):
            return "%s vni %d %s: not static: %s" % (leaf.name, vni, mac, m)
        r = check_kernel_neigh(leaf, "vlan%d" % vni, ip, mac)
        if r:
            return r
    return None


class ArpCapture:
    "ARP on an interface of a node, from now until stop()."

    count = 0

    def __init__(self, node, iface, underlay=False):
        ArpCapture.count += 1
        self.node = node
        self.path = os.path.join(
            get_topogen().logdir, "arp-%s-%d.pcap" % (node.name, ArpCapture.count)
        )
        bpf = "udp port 4789" if underlay else "arp"
        self.pid = start_capture(node, iface, self.path, bpf)

    def stop(self):
        "End the capture: [(op, psrc, pdst, hwsrc)] of every ARP seen."
        stop_capture(self.node, self.pid, self.path)
        out = []
        for p in rdpcap(self.path):
            if p.haslayer(ARP):
                a = p[ARP]
                out.append((a.op, a.psrc, a.pdst, a.hwsrc))
        logger.info("%s: ARP seen: %s", self.node.name, out)
        return out


def requests(arps, target):
    return [a for a in arps if a[0] == 1 and a[2] == target]


def replies(arps, target):
    "The MACs the ARP replies for target bind it to."
    return [a[3] for a in arps if a[0] == 2 and a[1] == target]


def resolve(tgen, target, rounds=2):
    """h2 resolves target (its gateway: ping a phantom through it, else
    target itself) rounds times, with a capture on h2's port and one on
    leaf1's underlay port. (h2's ARP, leaf1's ARP from the fabric)."""
    h2, leaf1 = tgen.gears["h2"], tgen.gears["leaf1"]
    host = ArpCapture(h2, "h2-eth0")
    fabric = ArpCapture(leaf1, "leaf1-eth0", underlay=True)
    for _ in range(rounds):
        h2.run("ip neigh flush dev h2-eth0")
        h2.run("ping -c 1 -W 1 %s" % (PHANTOM if target == h2_gateway(h2) else target))
    return host.stop(), fabric.stop()


def h2_gateway(h2):
    out = h2.cmd_raises("ip -4 route show default")
    return out.split()[2]


def check_answered(tgen, target, mac, suppressed):
    """h2 asks for target and gets mac in one reply per request. With
    suppression on, leaf2 answers and the request never crosses the
    fabric, without it leaf1 sees the request inside VXLAN."""
    host, fabric = resolve(tgen, target)
    asked = requests(host, target)
    got = replies(host, target)
    assert asked, "h2 sent no ARP request for %s: %s" % (target, host)
    assert got and set(got) == {mac}, "h2 got %s for %s, expected %s" % (
        got,
        target,
        mac,
    )
    # one answer per request, also over the fabric: a second answerer
    # would show as more replies than requests
    if suppressed:
        assert len(got) == len(asked), "%d replies for %d requests of %s" % (
            len(got),
            len(asked),
            target,
        )
    else:
        assert len(got) <= len(asked), "%d replies for %d requests of %s" % (
            len(got),
            len(asked),
            target,
        )
    crossed = requests(fabric, target)
    if suppressed:
        assert not crossed, "a request for %s crossed the fabric: %s" % (
            target,
            crossed,
        )
    else:
        assert crossed, "no request for %s crossed the fabric: %s" % (target, fabric)


def suppress(leaf, on):
    leaf.cmd_raises(
        "bridge link set dev vxlan0 neigh_suppress %s" % ("on" if on else "off")
    )


#
# tests
#


def test_evpn_convergence():
    "Both leaves see each other as remote VTEP on both VNIs."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


def test_config():
    """leaf1 takes the standard IRB configuration and sends exactly its
    IRB routes, leaf2 takes bridge domains without IRB and sends none for
    its own MACs."""
    tgen = _tgen()
    leaf1, leaf2, spine = tgen.gears["leaf1"], tgen.gears["leaf2"], tgen.gears["spine"]
    edit_ok(leaf1, "merge", ROOT, std_services("leaf1"))
    edit_ok(leaf2, "merge", ROOT, services(vpls(100), vpls(200)))
    expect(check_std, tgen, "leaf1", only_irb=True)
    own = [unique_mac("leaf2", 100), unique_mac("leaf2", 200), VMAC4, any_mac(200)]
    for vni in (100, 200):
        expect(check_type2, spine, leaf2, vni, [], exact=True, only_macs=own)


def test_gateway_entries():
    """leaf2 has every IRB route of leaf1 as a remote, static entry
    towards leaf1 in zebra and as a neighbor on its SVI, the unique and
    the anycast address of VNI 100 and the anycast address of VNI 200."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    for vni in (100, 200):
        expect(check_entries, leaf2, vni)


def test_mode1_gateway_arp_suppressed():
    """h2 resolves its mode 1 gateway to the shared MAC of VNI 200: leaf2
    answers each request itself from the entry, nothing crosses the
    fabric."""
    tgen = _tgen()
    check_answered(tgen, vip(200), any_mac(200), suppressed=True)


def test_mode1_gateway_arp_flooded_without_suppression():
    """Without ARP suppression on leaf2 the request crosses the fabric and
    leaf1 answers it, with the shared MAC and once per request."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    suppress(leaf2, False)
    try:
        check_answered(tgen, vip(200), any_mac(200), suppressed=False)
    finally:
        suppress(leaf2, True)


def test_mode1_routed():
    """h2 reaches h1 in the other subnet through leaf1, the only gateway:
    leaf1 resolves h2 over the fabric and h2's answer to the shared MAC
    finds its way to leaf1."""
    tgen = _tgen()
    h1, h2 = tgen.gears["h1"], tgen.gears["h2"]
    expect(ping, h2, HOSTS["h1"]["ip"])
    expect(ping, h1, HOSTS["h2"]["ip"])


def test_mode2_gateway_arp_suppressed():
    """h2 moves to VLAN 100, which leaf1 serves in mode 2: leaf2 answers a
    request for the anycast address with the anycast MAC and one for
    leaf1's unique address with leaf1's unique MAC, nothing crosses the
    fabric. The anycast address is never bound to the unique MAC."""
    tgen = _tgen()
    leaf2, h2 = tgen.gears["leaf2"], tgen.gears["h2"]
    leaf2.cmd_raises("bridge vlan del vid 200 dev leaf2-eth1")
    leaf2.cmd_raises("bridge vlan add vid 100 dev leaf2-eth1 pvid untagged")
    h2.cmd_raises("ip addr flush dev h2-eth0")
    h2.cmd_raises("ip addr add %s/24 dev h2-eth0" % H2_VLAN100)
    h2.cmd_raises("ip route replace default via %s" % vip(100))
    expect(check_entries, leaf2, 100)
    check_answered(tgen, vip(100), VMAC4, suppressed=True)
    check_answered(tgen, unique_ip("leaf1", 100), unique_mac("leaf1", 100), True)


def test_mode2_gateway_arp_flooded_without_suppression():
    """Without suppression leaf1 answers for the anycast address from
    gw100 with the anycast MAC, its SVI never answers for it with the
    unique MAC."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    suppress(leaf2, False)
    try:
        check_answered(tgen, vip(100), VMAC4, suppressed=False)
    finally:
        suppress(leaf2, True)


def test_mode2_routed():
    """h2 reaches leaf1's address in VLAN 200 through the anycast gateway,
    and leaf1 resolves h2 from its unique address over the fabric."""
    tgen = _tgen()
    h2 = tgen.gears["h2"]
    expect(ping, h2, vip(200))


def test_gateway_withdrawn():
    """leaf1's gw100 goes down: leaf2 removes the anycast entry of VNI 100
    from zebra and its SVI, the unique entry stays. Up again, it is back,
    and h2 resolves the gateway to the anycast MAC again."""
    tgen = _tgen()
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    anycast = [(vip(100), VMAC4)]
    unique = [(unique_ip("leaf1", 100), unique_mac("leaf1", 100))]
    leaf1.cmd_raises("ip link set gw100 down")
    expect(check_entries, leaf2, 100, False, anycast)
    expect(check_entries, leaf2, 100, True, unique)
    leaf1.cmd_raises("ip link set gw100 up")
    expect(check_entries, leaf2, 100, True, anycast)
    check_answered(tgen, vip(100), VMAC4, suppressed=True)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
