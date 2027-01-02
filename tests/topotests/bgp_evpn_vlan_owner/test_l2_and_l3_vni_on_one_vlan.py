#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
An L2 VNI and an L3 VNI on one VLAN of leaf1's bridge, or on its bridge without
VLAN filtering, with one VXLAN device each. The SVI of the VLAN is the L3
VNI's too. leaf2 has the same VNIs on VLANs of their own.

For both kinds of bridge and for both orders in which the devices come, with
the SVI in the tenant VRF before them or after them:

- both VNIs are announced: leaf1 and leaf2 have each other as VTEP of the L2
  VNI, and the L3 VNI is up with the SVI,
- h1's MAC is learned in the L2 VNI and is at the peers,
- h1 reaches an address behind leaf2 that is routed over the L3 VNI,
- h1's address is learned in the L2 VNI and is at the peers.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok
from lib.topogen import get_topogen

from vlan_owner_common import (
    VLAN,
    check_host_address,
    check_host_mac,
    check_l2vni,
    make_bridge,
    make_vxlan,
    tenant_vrf,
)
from irb_edge_common import (
    LEAF_LO,
    LEAVES,
    add_svi,
    addr,
    base_dataplane,
    expect,
    host_ports,
    ip_vrf,
    ping,
    start,
    unique_mac,
    vip,
    vni_map,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

L2VNI, L3VNI = 100, 4000
TENANT_BGP = "/frr-vrf:vrf[name='T10']/frr-bgp:bgp"
FAR = "10.99.0.2"
# what each leaf announces as IP prefix route
PREFIX = {"leaf1": "10.0.100.0/24", "leaf2": FAR + "/32"}


def dataplane(leaf):
    """leaf2: both VNIs on a VLAN each, and FAR in the tenant VRF. leaf1: the
    VRF alone, its bridge is made by the fixture."""
    if leaf.name == "leaf1":
        tenant_vrf(leaf)
        return
    base_dataplane(leaf)
    host_ports(leaf)
    vni_map(leaf, L3VNI)
    leaf.cmd_raises("bridge vlan add vid %d dev bridge self" % L3VNI)
    add_svi(leaf, L3VNI, unique_mac("leaf2", VLAN))
    leaf.cmd_raises("ip link add far type dummy")
    leaf.cmd_raises("ip link set far master t10 up")
    addr(leaf, "far", FAR + "/32")


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(mod, dataplane)
    for name in LEAVES:
        leaf = tgen.gears[name]
        ip_vrf(leaf, L3VNI, router_id=LEAF_LO[name], families=("ipv4",))
        networks = {"ipv4-unicast": {"network": [{"prefix": PREFIX[name]}]}}
        edit_ok(
            leaf, "merge", TENANT_BGP, {"frr-bgp:bgp": {"address-family": networks}}
        )


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    # the fixture makes the bridge of each case anew: a failure stops none
    return get_topogen()


@pytest.fixture(
    scope="module",
    params=[
        ("filtering", "L2 first", "SVI before"),
        ("filtering", "L3 first", "SVI before"),
        ("filtering", "L2 first", "SVI last"),
        ("filtering", "L3 first", "SVI last"),
        ("plain", "L2 first", "SVI before"),
        ("plain", "L3 first", "SVI before"),
        ("plain", "L2 first", "SVI last"),
        ("plain", "L3 first", "SVI last"),
    ],
    ids=lambda p: "%s, %s, %s" % p,
)
def shared(request):
    """leaf1 with both devices on the place. The devices come one after the
    other, zebra has read the first before the second one is made."""
    bridge, order, when = request.param
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    filtering = bridge == "filtering"
    make_bridge(leaf1, filtering)
    svi = "vlan%d" % VLAN if filtering else "bridge"
    if when == "SVI before":
        make_svi(leaf1, filtering)
    for vni in (L2VNI, L3VNI) if order == "L2 first" else (L3VNI, L2VNI):
        make_vxlan(leaf1, vni, VLAN if filtering else None)
        expect(check_device_known, leaf1, vni)
    if when == "SVI last":
        make_svi(leaf1, filtering)
    yield svi
    for dev in ("vxlan%d" % L2VNI, "vxlan%d" % L3VNI, svi, "bridge"):
        leaf1.cmd("ip link del %s" % dev)


def make_svi(leaf, filtering):
    """The SVI of the place, in the tenant VRF with the gateway's address: the
    VLAN device of the bridge that filters, or the bridge itself."""
    mac = unique_mac(leaf.name, VLAN)
    if filtering:
        svi = add_svi(leaf, VLAN, mac)
        leaf.cmd_raises(
            "bridge fdb replace %s dev bridge vlan %d self local" % (mac, VLAN)
        )
    else:
        svi = "bridge"
        leaf.cmd_raises("ip link set bridge address %s" % mac)
        leaf.cmd_raises("ip link set bridge master t10")
    addr(leaf, svi, vip(VLAN) + "/24")


def check_device_known(leaf, vni):
    "zebra has read the VXLAN device of vni."
    out = leaf.vtysh_cmd("show evpn vni %d json" % vni, isjson=True)
    if "vxlan%d" % vni not in str(out):
        return "%s: VNI %d is %s" % (leaf.name, vni, out)
    return None


def check_l3vni(tgen, svi):
    out = tgen.gears["leaf1"].vtysh_cmd("show evpn vni %d json" % L3VNI, isjson=True)
    if (out.get("state"), out.get("sviIntf")) != ("Up", svi):
        return "leaf1 VNI %d: %s" % (L3VNI, out)
    return None


def test_both_are_announced(shared):
    tgen = _tgen()
    expect(check_l2vni, tgen, L2VNI, count=60)
    expect(check_l3vni, tgen, shared)
    # one does not push the other out when both have settled
    expect(check_l2vni, tgen, L2VNI)


def test_host_mac_is_learned(shared):
    tgen = _tgen()
    expect(ping, tgen.gears["h1"], vip(VLAN))
    expect(check_host_mac, tgen, L2VNI)


def test_routed_traffic_passes(shared):
    "h1's packets to FAR and the replies travel over the L3 VNI."
    tgen = _tgen()
    expect(ping, tgen.gears["h1"], FAR)
    routes = tgen.gears["leaf1"].vtysh_cmd(
        "show ip route vrf t10 %s/32 json" % FAR, isjson=True
    )
    hops = [
        (n.get("ip"), n.get("interfaceName"))
        for r in routes.get(FAR + "/32", [])
        for n in r["nexthops"]
    ]
    assert hops == [(LEAF_LO["leaf2"], shared)], "leaf1 routes %s: %s" % (FAR, routes)


def test_host_address_is_learned(shared):
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    leaf1.cmd("ip neigh flush dev %s" % shared)
    expect(ping, tgen.gears["h1"], vip(VLAN))
    expect(check_host_address, tgen, L2VNI)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
