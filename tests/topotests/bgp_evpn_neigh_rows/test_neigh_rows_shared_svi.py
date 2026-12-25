#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The kernel's neighbor rows on an SVI that an L2 VNI and an L3 VNI of leaf1
share, after the kernel took them all.

The topology and the routers' configuration are those of bgp_evpn_irb_edge. On
leaf1 the L2 VNI 100 and the L3 VNI 4000 have a VXLAN device each on VLAN 100,
or on a bridge without VLAN filtering, which is the SVI itself. h2 is behind
leaf2 in VNI 100, with an IPv4 and an IPv6 address: leaf1 has a remote row for
each. leaf2 announces a prefix of the tenant VRF: leaf1 has a row for its next
hop too, leaf2 with its router MAC.

The SVI goes down and up, or is deleted and made again, and nobody says
anything: the row of the next hop is back, and so are those of h2. That holds
for both orders in which the devices came.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../bgp_evpn_irb_edge"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok
from lib.topogen import get_topogen

from irb_edge_common import (
    BRIDGE_AGEING,
    LEAF_LO,
    LEAVES,
    access_port,
    add_svi,
    addr,
    base_dataplane,
    expect,
    host_mac,
    ip_vrf,
    ping,
    start,
    unique_ip,
    unique_ip6,
    unique_mac,
    vni_map,
)
from neigh_rows_common import check_rows

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

L2VNI, L3VNI = 100, 4000
VLAN = L2VNI
H2_IP, H2_IP6 = "10.0.100.20", "2001:db8:100::20"
FAR = "10.99.0.2/32"
ROUTER_MAC = "02:be:ef:00:02:a0"
TENANT_BGP = "/frr-vrf:vrf[name='T10']/frr-bgp:bgp"


def dataplane(leaf):
    """leaf2: both VNIs on a VLAN each of one VXLAN device, h2 in VLAN 100, and
    FAR in the tenant VRF. leaf1: the VRF alone, the fixture makes the rest."""
    if leaf.name == "leaf1":
        leaf.cmd_raises("ip link add t10 type vrf table 10")
        leaf.cmd_raises("ip link set t10 up")
        leaf.cmd_raises("sysctl -w net.ipv4.conf.all.forwarding=1")
        return
    base_dataplane(leaf)
    access_port(leaf, "leaf2-eth1", VLAN)
    svi_with_addresses(leaf)
    vni_map(leaf, L3VNI)
    leaf.cmd_raises("bridge vlan add vid %d dev bridge self" % L3VNI)
    add_svi(leaf, L3VNI, ROUTER_MAC)
    leaf.cmd_raises("ip link add far type dummy")
    leaf.cmd_raises("ip link set far master t10 up")
    addr(leaf, "far", FAR)


def svi_with_addresses(leaf):
    "vlan100 with the leaf's MAC and addresses."
    mac = unique_mac(leaf.name, VLAN)
    svi = add_svi(leaf, VLAN, mac)
    leaf.cmd_raises("bridge fdb replace %s dev bridge vlan %d self local" % (mac, VLAN))
    addresses(leaf, svi)
    return svi


def addresses(leaf, svi):
    leaf.cmd("ip addr add %s/24 dev %s" % (unique_ip(leaf.name, VLAN), svi))
    leaf.cmd("ip -6 addr add %s/64 dev %s nodad" % (unique_ip6(leaf.name, VLAN), svi))


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(mod, dataplane)
    for name in LEAVES:
        ip_vrf(tgen.gears[name], L3VNI, router_id=LEAF_LO[name], families=("ipv4",))
    networks = {"ipv4-unicast": {"network": [{"prefix": FAR}]}}
    bgp = {"frr-bgp:bgp": {"address-family": networks}}
    edit_ok(tgen.gears["leaf2"], "merge", TENANT_BGP, bgp)
    h2 = tgen.gears["h2"]
    h2.cmd_raises("ip addr flush dev h2-eth0")
    h2.cmd_raises("ip addr add %s/24 dev h2-eth0" % H2_IP)
    h2.cmd_raises("ip -6 addr add %s/64 dev h2-eth0 nodad" % H2_IP6)


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    # the fixture makes the SVI of each test anew: a failure stops none
    return get_topogen()


@pytest.fixture(
    params=[
        ("filtering", "L2 first"),
        ("filtering", "L3 first"),
        ("plain", "L2 first"),
    ],
    ids=lambda p: "%s, %s" % p,
)
def shared(request):
    """The SVI of leaf1 that both VNIs share. It is there before the VXLAN
    devices, which come in the order named."""
    leaf1 = _tgen().gears["leaf1"]
    filtering = request.param[0] == "filtering"
    leaf1.cmd_raises(
        "ip link add bridge type bridge stp_state 0 vlan_filtering %d"
        " mcast_snooping 0 ageing_time %d" % (filtering, BRIDGE_AGEING)
    )
    leaf1.cmd_raises("ip link set bridge addrgenmode none")
    if filtering:
        leaf1.cmd_raises("bridge vlan add vid %d dev bridge self" % VLAN)
        leaf1.cmd_raises("ip link set bridge up")
        svi = svi_with_addresses(leaf1)
    else:
        svi = "bridge"
        leaf1.cmd_raises("ip link set bridge address %s" % unique_mac("leaf1", VLAN))
        leaf1.cmd_raises("ip link set bridge master t10")
        leaf1.cmd_raises("ip link set bridge up")
        addresses(leaf1, svi)
    vnis = (L2VNI, L3VNI) if request.param[1] == "L2 first" else (L3VNI, L2VNI)
    for vni in vnis:
        dev = "vxlan%d" % vni
        for cmd in (
            "ip link add %s type vxlan id %d dstport 4789 local %s nolearning"
            % (dev, vni, LEAF_LO["leaf1"]),
            "ip link set %s master bridge addrgenmode none" % dev,
            "bridge link set dev %s learning off" % dev,
        ):
            leaf1.cmd_raises(cmd)
        if filtering:
            leaf1.cmd_raises("bridge vlan del vid 1 dev %s" % dev)
            leaf1.cmd_raises(
                "bridge vlan add vid %d dev %s pvid untagged" % (VLAN, dev)
            )
        leaf1.cmd_raises("ip link set %s up" % dev)

        # zebra has read this device before the next one is made
        def known():
            out = leaf1.vtysh_cmd("show evpn vni %d json" % vni, isjson=True)
            return None if dev in str(out) else "leaf1 VNI %d: %s" % (vni, out)

        expect(known)
    yield svi
    for dev in ("vxlan%d" % L2VNI, "vxlan%d" % L3VNI, svi, "bridge"):
        leaf1.cmd("ip link del %s" % dev)


def all_rows(tgen):
    "The rows of the L3 VNI's next hop and of h2 in the L2 VNI."
    mac = host_mac(tgen.gears["h2"])
    return {
        LEAF_LO["leaf2"]: ("remote", ROUTER_MAC),
        H2_IP: ("remote", mac),
        H2_IP6: ("remote", mac),
    }


def h2_speaks(tgen):
    h2 = tgen.gears["h2"]
    for ip in (unique_ip("leaf2", VLAN), unique_ip6("leaf2", VLAN)):
        expect(ping, h2, ip)


def rows_before(shared):
    "leaf1 has the rows of both VNIs on the one SVI."
    tgen = _tgen()
    h2_speaks(tgen)
    leaf1 = tgen.gears["leaf1"]
    expect(check_rows, leaf1, all_rows(tgen), shared, count=60)


def test_rows_before(shared):
    rows_before(shared)


def test_svi_down_and_up(shared):
    rows_before(shared)
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    leaf1.cmd_raises("ip link set %s down" % shared)
    leaf1.cmd_raises("ip link set %s up" % shared)
    addresses(leaf1, shared)
    expect(check_rows, leaf1, all_rows(tgen), shared)


def test_svi_made_again(shared):
    """The VLAN device of the bridge that filters. The bridge itself cannot be
    made again without its ports: there it is taken out of the VRF and put
    back, which costs the rows as well."""
    rows_before(shared)
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    if shared == "bridge":
        leaf1.cmd_raises("ip link set bridge nomaster")
        leaf1.cmd_raises("ip link set bridge master t10")
        addresses(leaf1, shared)
    else:
        leaf1.cmd_raises("ip link del %s" % shared)
        svi_with_addresses(leaf1)
    expect(check_rows, leaf1, all_rows(tgen), shared)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
