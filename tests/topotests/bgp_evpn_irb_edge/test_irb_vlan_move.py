#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
An L2VNI that moves to another VLAN takes the tenant of the new VLAN's SVI.

leaf1 carries VNI 100 on its own VXLAN device vx100, VLAN-aware bridge,
PVID 100. vlan100 (10.0.100.11/24) is in VRF t10 (L3VNI 1000), vlan300
(10.0.30.11/24) in VRF t20 (L3VNI 2000). VNI 100 has advertise-subnet.

Moving the PVID of vx100 to 300 binds VNI 100 to vlan300: zebra and bgpd
name t20 as its tenant and vlan300 as its SVI, the subnet of vlan100 is
withdrawn from t10 and the one of vlan300 is advertised in t20, as leaf2
sees in its VRFs. Moving it back restores the first binding.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

from lib import topotest
from lib.topogen import get_topogen

from irb_edge_common import (
    LEAF_IDX,
    LEAF_LO,
    LEAVES,
    add_bridge,
    addr,
    config,
    expect,
    start,
)

pytestmark = [pytest.mark.bgpd]

VNI = 100
L3VNIS = {"t10": 1000, "t20": 2000}
ADDR = {100: "10.0.100.11/24", 300: "10.0.30.11/24"}
SUBNET = {100: "10.0.100.0/24", 300: "10.0.30.0/24"}
VRF_OF = {100: "t10", 300: "t20"}


# its run-time configuration is classic BGP text
CLASSIC_BGPD = True

pytestmark = pytestmark + [
    pytest.mark.skip(
        reason="its subject is a classic bgpd: an L2VNI taking its tenant from the kernel's VLAN binding"
    )
]


def rmac(leaf, l3vni):
    return "02:be:ef:00:%02x:%02x" % (LEAF_IDX[leaf], l3vni // 1000)


def vxlan(leaf, vni, pvid):
    dev = "vx%d" % vni
    leaf.cmd_raises(
        "ip link add %s type vxlan id %d dstport 4789 local %s nolearning"
        % (dev, vni, LEAF_LO[leaf.name])
    )
    leaf.cmd_raises("ip link set %s master bridge addrgenmode none" % dev)
    leaf.cmd_raises("bridge link set dev %s learning off" % dev)
    leaf.cmd_raises("bridge vlan del vid 1 dev %s" % dev)
    leaf.cmd_raises("bridge vlan add vid %d dev %s pvid untagged" % (pvid, dev))
    leaf.cmd_raises("ip link set %s up" % dev)


def svi(leaf, vid, vrf, mac):
    dev = "vlan%d" % vid
    leaf.cmd_raises("bridge vlan add vid %d dev bridge self" % vid)
    leaf.cmd_raises("ip link add link bridge name %s type vlan id %d" % (dev, vid))
    leaf.cmd_raises("ip link set %s address %s addrgenmode none" % (dev, mac))
    leaf.cmd_raises("ip link set %s master %s" % (dev, vrf))
    leaf.cmd_raises("ip link set %s up" % dev)
    return dev


def dataplane(leaf):
    name = leaf.name
    add_bridge(leaf)
    for table, (vrf, l3vni) in enumerate(sorted(L3VNIS.items()), start=10):
        leaf.cmd_raises("ip link add %s type vrf table %d" % (vrf, table))
        leaf.cmd_raises("ip link set %s up" % vrf)
        vxlan(leaf, l3vni, l3vni)
        svi(leaf, l3vni, vrf, rmac(name, l3vni))
    if name == "leaf1":
        vxlan(leaf, VNI, 100)
        for vid in (100, 300):
            dev = svi(leaf, vid, VRF_OF[vid], "02:be:ef:01:%02x:01" % (vid & 0xFF))
            addr(leaf, dev, ADDR[vid])
    leaf.cmd_raises("sysctl -w net.ipv4.ip_forward=1")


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


def check_binding(leaf, vid):
    "zebra and bgpd bind VNI 100 to vlan<vid> in its VRF."
    want_svi, want_vrf = "vlan%d" % vid, VRF_OF[vid]
    z = leaf.vtysh_cmd("show evpn vni %d json" % VNI, isjson=True)
    if z.get("tenantVrf") != want_vrf or z.get("sviInterface") != want_svi:
        return "zebra: tenant %s SVI %s, expected %s %s" % (
            z.get("tenantVrf"),
            z.get("sviInterface"),
            want_vrf,
            want_svi,
        )
    b = leaf.vtysh_cmd("show bgp l2vpn evpn vni %d json" % VNI, isjson=True)
    if b.get("sviInterface") != want_svi:
        return "bgpd: SVI %s, expected %s" % (b.get("sviInterface"), want_svi)
    for vrf, l3vni in L3VNIS.items():
        for daemon, cmd in (
            ("bgpd", "show bgp l2vpn evpn vni %d json"),
            ("zebra", "show evpn vni %d json"),
        ):
            out = leaf.vtysh_cmd(cmd % l3vni, isjson=True)
            l2vnis = [int(v) for v in out.get("l2Vnis", [])]
            if (VNI in l2vnis) != (vrf == want_vrf):
                return "%s: VRF %s L2VNIs %s" % (daemon, vrf, l2vnis)
    return None


def check_subnets(leaf2, vid):
    """leaf2 has leaf1's subnet of vlan<vid> in its VRF, the other one
    nowhere (vid None: none of them)."""
    for v, prefix in SUBNET.items():
        for vrf in L3VNIS:
            out = leaf2.vtysh_cmd(
                "show bgp vrf %s ipv4 unicast %s json" % (vrf, prefix), isjson=True
            )
            hops = [
                h.get("ip") for p in out.get("paths", []) for h in p.get("nexthops", [])
            ]
            have = LEAF_LO["leaf1"] in hops
            want = vid is not None and v == vid and vrf == VRF_OF[vid]
            if have != want:
                return "leaf2 VRF %s %s from leaf1: %s, expected %s" % (
                    vrf,
                    prefix,
                    have,
                    want,
                )
    return None


def test_baseline():
    "VNI 100 is bound to vlan100 in t10 and its subnet is advertised there."
    tgen = _tgen()
    for name in LEAVES:
        leaf = tgen.gears[name]
        for vrf, l3vni in sorted(L3VNIS.items()):
            config(
                leaf,
                "configure terminal\nvrf %s\n vni %d\nexit-vrf\n"
                "router bgp 65000 vrf %s\n bgp router-id %s\n"
                " address-family l2vpn evpn\n  advertise ipv4 unicast\n"
                " exit-address-family\nexit\n" % (vrf, l3vni, vrf, LEAF_LO[name]),
            )
    config(
        tgen.gears["leaf1"],
        "configure terminal\nrouter bgp 65000\n address-family l2vpn evpn\n"
        "  vni %d\n   advertise-subnet\n" % VNI,
    )
    expect(check_binding, tgen.gears["leaf1"], 100, count=60)
    expect(check_subnets, tgen.gears["leaf2"], 100, count=60)


def test_pvid_moves_to_svi_in_other_vrf():
    """The PVID of vx100 moves to 300: VNI 100 belongs to t20 now, with
    vlan300's subnet there and vlan100's gone from t10. Moving back
    restores the first binding."""
    tgen = _tgen()
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    leaf1.cmd_raises("bridge vlan add vid 300 dev vx100 pvid untagged")
    leaf1.cmd_raises("bridge vlan del vid 100 dev vx100")
    expect(check_binding, leaf1, 300)
    expect(check_subnets, leaf2, 300)

    leaf1.cmd_raises("bridge vlan add vid 100 dev vx100 pvid untagged")
    leaf1.cmd_raises("bridge vlan del vid 300 dev vx100")
    expect(check_binding, leaf1, 100)
    expect(check_subnets, leaf2, 100)


def test_vxlan_flap_keeps_binding():
    """vx100 goes down and up with vlan100 staying up: while down the VNI
    and its subnet are gone, back up it is bound to vlan100 in t10 again,
    a member of L3VNI 1000 in zebra and bgpd, its subnet advertised."""
    tgen = _tgen()
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    expect(check_binding, leaf1, 100)
    leaf1.cmd_raises("ip link set vx100 down")
    expect(check_subnets, leaf2, None)
    leaf1.cmd_raises("ip link set vx100 up")
    expect(check_binding, leaf1, 100)
    expect(check_subnets, leaf2, 100)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
