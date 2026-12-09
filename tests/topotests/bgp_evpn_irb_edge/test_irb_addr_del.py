#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Address deletes on the devices carrying IRB sets (the old
bgp_evpn_gw_addr_del pins), IPv4, IPv6 and link-local, on the SVI and on
the macvlans. Deleting an address withdraws exactly its route, re-adding it
advertises it again.

VNI 100 (mode 2) carries every address kind with an L3VNI (VNI 1000) in
VRF t10:

- vlan100 (unique MAC, addrgenmode none): unique IPv4, IPv6 and
  link-local.
- gw100 (00:00:5e:00:01:01): the anycast IPv4 address.
- gw100v6 (00:00:5e:00:02:01): the anycast IPv6 address and link-local,
  the auto MAC of the set's IPv6 part.

With the L3VNI, MAC/IP routes carry the L3VNI label and the Router MAC.
A link-local route must not: it is an L2-only route (no RMAC, one label).
VNI 200 is mode 1 (anycast on vlan200).
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.topogen import get_topogen

from irb_edge_common import (
    config,
    LEAF_IDX,
    LEAF_LO,
    LEAVES,
    ROOT,
    VLL,
    VMAC4,
    VMAC6,
    add_macvlan,
    add_svi,
    addr,
    any_mac,
    base_dataplane,
    check_set_state,
    check_type2,
    check_vteps,
    ecomm,
    edit_ok,
    expect,
    irb_mode1,
    mode1_devices,
    paths,
    services,
    start,
    type2,
    unique_ip,
    unique_ip6,
    unique_ll,
    unique_mac,
    vip,
    vip6,
    vpls,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    ),
]

L3VNI = 1000


def rmac(leaf):
    return "02:be:ef:00:%02x:e8" % LEAF_IDX[leaf]


def dataplane(leaf):
    name = leaf.name
    base_dataplane(leaf, vnis=(100, 200, L3VNI))
    svi = add_svi(leaf, 100, unique_mac(name, 100), addrgen=False)
    addr(leaf, svi, unique_ip(name, 100) + "/24")
    addr(leaf, svi, unique_ip6(name, 100) + "/64")
    addr(leaf, svi, unique_ll(name, 100) + "/64")
    gw4 = add_macvlan(leaf, "gw100", svi, VMAC4)
    addr(leaf, gw4, vip(100) + "/32")
    gw6 = add_macvlan(leaf, "gw100v6", svi, VMAC6)
    addr(leaf, gw6, vip6(100) + "/128")
    addr(leaf, gw6, VLL + "/64")
    mode1_devices(leaf, 200)
    add_svi(leaf, L3VNI, rmac(name), addrgen=False)


def irb100(leaf):
    return {
        "dataplane": {"linux": {"unique-on-interface": "svi"}},
        "unique": {
            "ipv4": {"address": [unique_ip(leaf, 100) + "/24"]},
            "ipv6": {
                "link-local": unique_ll(leaf, 100),
                "address": [unique_ip6(leaf, 100) + "/64"],
            },
        },
        "anycast": [
            {
                "name": "gw",
                "ipv4": [vip(100)],
                "ipv6": {"link-local": VLL, "address": [vip6(100)]},
            }
        ],
    }


def routes100(leaf):
    "(mac, ip, link-local) of every IRB route of VNI 100."
    umac = unique_mac(leaf, 100)
    return [
        (umac, unique_ip(leaf, 100), False),
        (umac, unique_ip6(leaf, 100), False),
        (umac, unique_ll(leaf, 100), True),
        (VMAC4, vip(100), False),
        (VMAC6, vip6(100), False),
        (VMAC6, VLL, True),
    ]


ALL100 = [(m, ip) for m, ip, _ in routes100("leaf1")]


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


def without(*gone):
    return [k for k in ALL100 if k not in gone]


def check_l3vni(leaf):
    "zebra has the L3VNI up."
    out = leaf.vtysh_cmd("show evpn vni %d json" % L3VNI, isjson=True)
    if out.get("type") != "L3" or out.get("state") != "Up":
        return "%s: L3VNI %d: %s" % (leaf.name, L3VNI, out)
    return None


def test_evpn_convergence():
    "Both leaves see each other as remote VTEP on both L2VNIs."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


def test_baseline():
    """With the L3VNI up, leaf1 sends every IRB route of VNI 100 and the
    anycast route of VNI 200."""
    tgen = _tgen()
    for name in LEAVES:
        leaf = tgen.gears[name]
        config(
            leaf,
            "configure terminal\nvrf t10\n vni %d\nexit-vrf\n"
            "router bgp 65000 vrf t10\n bgp router-id %s\n"
            " address-family l2vpn evpn\n  advertise ipv4 unicast\n"
            "  advertise ipv6 unicast\n exit-address-family\nexit\n"
            % (L3VNI, LEAF_LO[name]),
        )
        edit_ok(
            leaf,
            "merge",
            ROOT,
            services(vpls(100, irb100(name)), vpls(200, irb_mode1(200))),
        )
    for name in LEAVES:
        expect(check_l3vni, tgen.gears[name], count=60)
    spine, leaf1 = tgen.gears["spine"], tgen.gears["leaf1"]
    expect(check_type2, spine, leaf1, 100, ALL100, exact=True, count=60)
    expect(check_type2, spine, leaf1, 200, [(any_mac(200), vip(200))], exact=True)
    expect(check_set_state, leaf1, 100, "advertised")
    expect(check_set_state, leaf1, 100, "advertised", "anycast")


def test_link_local_routes_are_l2_only():
    """Every non-link-local MAC/IP route of VNI 100 carries both labels
    (100/1000) and the Router MAC of leaf1's L3VNI. A link-local route
    carries the L2VNI label only and no Router MAC."""
    tgen = _tgen()
    spine, leaf1 = tgen.gears["spine"], tgen.gears["leaf1"]

    def check():
        routes = type2(spine, leaf1, 100)
        if routes is None:
            return "no RD"
        for mac, ip, ll in routes100("leaf1"):
            r = routes.get((mac, ip))
            if r is None:
                return "%s %s missing" % (mac, ip)
            for p in paths(r):
                label = str(p.get("vni"))
                has_rmac = ("Rmac:%s" % rmac("leaf1")) in ecomm(p)
                if ll and (label != "100" or "Rmac" in ecomm(p)):
                    return "link-local %s: vni %s, %s" % (ip, label, ecomm(p))
                if not ll and (label != "100/%d" % L3VNI or not has_rmac):
                    return "%s: vni %s, %s" % (ip, label, ecomm(p))
        return None

    expect(check)


def _del_readd(tgen, dev, prefix, key, kind):
    """Delete prefix from dev: exactly key's route goes and the set reads
    address-missing. Re-adding brings it back."""
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    addr(leaf1, dev, prefix, add=False)
    expect(check_type2, spine, leaf1, 100, without(key), exact=True)
    expect(check_set_state, leaf1, 100, "address-missing", kind, detail=key[1])
    addr(leaf1, dev, prefix)
    expect(check_type2, spine, leaf1, 100, ALL100, exact=True)
    expect(check_set_state, leaf1, 100, "advertised", kind)


def test_svi_ipv4_delete():
    "Deleting the unique IPv4 address of vlan100 withdraws its route only."
    tgen = _tgen()
    ip = unique_ip("leaf1", 100)
    _del_readd(tgen, "vlan100", ip + "/24", (unique_mac("leaf1", 100), ip), "unique")


def test_svi_ipv6_delete():
    "Deleting the unique IPv6 address of vlan100 withdraws its route only."
    tgen = _tgen()
    ip = unique_ip6("leaf1", 100)
    _del_readd(tgen, "vlan100", ip + "/64", (unique_mac("leaf1", 100), ip), "unique")


def test_svi_link_local_delete():
    "Deleting the unique link-local of vlan100 withdraws its route only."
    tgen = _tgen()
    ip = unique_ll("leaf1", 100)
    _del_readd(tgen, "vlan100", ip + "/64", (unique_mac("leaf1", 100), ip), "unique")


def test_macvlan_ipv4_delete():
    "Deleting the anycast IPv4 address of gw100 withdraws its route only."
    tgen = _tgen()
    _del_readd(tgen, "gw100", vip(100) + "/32", (VMAC4, vip(100)), "anycast")


def test_macvlan_ipv6_delete():
    "Deleting the anycast IPv6 address of gw100v6 withdraws its route only."
    tgen = _tgen()
    _del_readd(tgen, "gw100v6", vip6(100) + "/128", (VMAC6, vip6(100)), "anycast")


def test_macvlan_link_local_delete():
    "Deleting the anycast link-local of gw100v6 withdraws its route only."
    tgen = _tgen()
    _del_readd(tgen, "gw100v6", VLL + "/64", (VMAC6, VLL), "anycast")


def test_svi_flush():
    """Flushing every address of vlan100 withdraws the three unique routes
    at once and leaves the anycast routes on the macvlans alone."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    leaf1.cmd_raises("ip addr flush dev vlan100")
    expect(
        check_type2,
        spine,
        leaf1,
        100,
        [(VMAC4, vip(100)), (VMAC6, vip6(100)), (VMAC6, VLL)],
        exact=True,
    )
    addr(leaf1, "vlan100", unique_ip("leaf1", 100) + "/24")
    addr(leaf1, "vlan100", unique_ip6("leaf1", 100) + "/64")
    addr(leaf1, "vlan100", unique_ll("leaf1", 100) + "/64")
    expect(check_type2, spine, leaf1, 100, ALL100, exact=True)


def test_anycast_svi_delete():
    """Mode 1: deleting the anycast address of vlan200 withdraws the
    route, re-adding brings it back."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    key = (any_mac(200), vip(200))
    expect(check_type2, spine, leaf1, 200, [key], exact=True)
    addr(leaf1, "vlan200", vip(200) + "/24", add=False)
    expect(check_type2, spine, leaf1, 200, (), exact=True)
    expect(check_set_state, leaf1, 200, "address-missing", "anycast")
    addr(leaf1, "vlan200", vip(200) + "/24")
    expect(check_type2, spine, leaf1, 200, [key], exact=True)


def test_unique_prefix_length_mismatch():
    """The kernel has the unique IPv4 address with another prefix length
    than configured: config and kernel disagree, the route is withdrawn
    (address-missing). The configured length brings it back."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    ip = unique_ip("leaf1", 100)
    key = (unique_mac("leaf1", 100), ip)
    addr(leaf1, "vlan100", ip + "/24", add=False)
    addr(leaf1, "vlan100", ip + "/25")
    expect(check_type2, spine, leaf1, 100, without(key), exact=True)
    expect(check_set_state, leaf1, 100, "address-missing", detail=ip)
    addr(leaf1, "vlan100", ip + "/25", add=False)
    addr(leaf1, "vlan100", ip + "/24")
    expect(check_type2, spine, leaf1, 100, ALL100, exact=True)


def test_ipv6_dad_failed_not_advertised():
    """leaf1's unique IPv6 address fails duplicate address detection
    (leaf2's vlan100 holds it too and answers leaf1's DAD probe over the
    fabric). The kernel keeps the address as dadfailed, unusable, so config
    and kernel do not agree: the route must not be advertised and the set
    reads address-missing. Without the duplicate, a fresh address is
    advertised again."""
    tgen = _tgen()
    leaf1, leaf2, spine = tgen.gears["leaf1"], tgen.gears["leaf2"], tgen.gears["spine"]
    ip = unique_ip6("leaf1", 100)
    key = (unique_mac("leaf1", 100), ip)
    addr(leaf1, "vlan100", ip + "/64", add=False)
    expect(check_type2, spine, leaf1, 100, without(key), exact=True)
    addr(leaf2, "vlan100", ip + "/64")
    leaf1.cmd_raises("ip addr add %s/64 dev vlan100" % ip)

    def dad_failed():
        out = leaf1.cmd_raises("ip -j -6 addr show dev vlan100")
        for a in json.loads(out)[0].get("addr_info", []):
            if a.get("local") == ip:
                return None if a.get("dadfailed") else "no DAD failure yet: %s" % a
        return "%s not on vlan100" % ip

    expect(dad_failed)
    try:
        expect(check_set_state, leaf1, 100, "address-missing", detail=ip)
        expect(check_type2, spine, leaf1, 100, without(key), exact=True)
    finally:
        addr(leaf2, "vlan100", ip + "/64", add=False)
        addr(leaf1, "vlan100", ip + "/64", add=False)
        addr(leaf1, "vlan100", ip + "/64")
    expect(check_type2, spine, leaf1, 100, ALL100, exact=True)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
