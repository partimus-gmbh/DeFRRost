#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A redundancy-mode vrrp set on the gateway pair leaf1 and leaf2 with the
multihomed host hm on their Ethernet segment, see irb_mh_common.py for the
topology. vrrpd runs on both leaves, leaf1 at priority 150, leaf2 at 100.

VNI 100 is unique-on-interface svi: the SVI carries the leaf's unique MAC
and addresses, the vrrp set gw (group-id 1, the VRRP MACs
00:00:5e:00:01:01 and 00:00:5e:00:02:01) lives on the macvlans gw100 and
gw100v6 in mode bridge, without a local FDB entry of the set's MACs.
VNI 200 is mode 2 with an all-active set, the routed bridge domain of h1
(behind leaf1) and h3 (behind leaf2). A request a leaf routes from hm
reaches its target with the MAC of that leaf's vlan200 as source.

Neighbor suppression is off on the VXLAN ports: with it on, a host behind
the vrrp backup cannot resolve the set's addresses.

- Election: leaf1 is master of both families and serves the set's MACs,
  leaf2 stands by with its devices protodown and installs leaf1's routes
  of the set's MACs. The spine has the set's routes from leaf1 alone,
  static and with ESI 0. The segment keeps leaf1 as DF.
- Forwarding from the segment: hm sending on its member to the backup
  leaf2 reaches h1 and h3 routed by the master leaf1 only, as it does
  through its member to leaf1.
- Failover: leaf1 at a priority below leaf2's moves the set to leaf2,
  and back at its priority to leaf1. In each state hm's requests through
  either member are routed by the master only, and the segment's routes
  (Ethernet auto-discovery and Ethernet segment) at the spine and the DF
  election stay as they were once the set was configured.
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

from irb_mh_common import (
    HOSTS,
    LEAVES,
    VLL,
    VMAC4,
    VMAC6,
    add_macvlan,
    add_svi,
    addr,
    case_convergence,
    check_es_both,
    check_type2,
    expect,
    irb2,
    local_fdb,
    mh_base,
    mode2_kernel,
    paths,
    ping,
    put_services,
    services,
    set_active,
    start,
    stop,
    type2,
    unique_ip,
    unique_ip6,
    unique_ll,
    unique_mac,
    vip,
    vip6,
    vpls,
    zebra_mac,
)
from irb_edge_common import LEAF_LO, MODULE, VPLS, bd, check_delivery, echo_routers

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PRIORITY = {"leaf1": 150, "leaf2": 100}
GROUP_ID = 1
FAMILY_DEV = {"ipv4": "gw100", "ipv6": "gw100v6"}
FAMILY_MAC = {"ipv4": VMAC4, "ipv6": VMAC6}
TARGETS = {"h1": HOSTS["h1"]["ip"], "h3": HOSTS["h3"]["ip"]}
ES_ROUTES = {}


def vrrp_kernel(leaf, vni=100):
    """The SVI with the unique MAC and addresses, the set's macvlans in mode
    bridge with the VRRP MACs and the set's addresses."""
    name = leaf.name
    svi = add_svi(leaf, vni, unique_mac(name, vni), addrgen=False)
    addr(leaf, svi, unique_ip(name, vni) + "/24")
    addr(leaf, svi, unique_ip6(name, vni) + "/64")
    addr(leaf, svi, unique_ll(name, vni) + "/64")
    local_fdb(leaf, unique_mac(name, vni), vni)
    gw4 = add_macvlan(leaf, FAMILY_DEV["ipv4"], svi, VMAC4, mode="bridge")
    addr(leaf, gw4, vip(vni) + "/32")
    gw6 = add_macvlan(leaf, FAMILY_DEV["ipv6"], svi, VMAC6, mode="bridge")
    addr(leaf, gw6, VLL + "/64")
    addr(leaf, gw6, vip6(vni) + "/128")


def dataplane(leaf):
    mh_base(leaf)
    leaf.cmd_raises("bridge link set dev vxlan0 neigh_suppress off")
    vrrp_kernel(leaf)
    mode2_kernel(leaf, 200)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, dataplane, vrrpd=LEAVES)


def teardown_module(_mod):
    stop(get_topogen())


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def irb_vrrp(leaf, priority):
    "VNI 100 of mode 2 with its anycast set as the vrrp set gw."
    irb = irb2(leaf, 100)
    gw = irb["anycast"][0]
    gw["redundancy-mode"] = "vrrp"
    gw["vrrp"] = {"group-id": GROUP_ID, "priority": priority}
    return irb


def configure(tgen, leaf, priority=None):
    put_services(
        tgen.gears[leaf],
        services(
            vpls(100, irb_vrrp(leaf, priority or PRIORITY[leaf])),
            vpls(200, irb2(leaf, 200)),
        ),
    )


def es_routes(spine):
    """{route type: sorted [(RD, prefix, next hops)]} of the Ethernet
    auto-discovery and Ethernet segment routes the spine has."""
    out = {}
    for kind in ("ead", "es"):
        table = json.loads(
            spine.vtysh_cmd("show bgp l2vpn evpn route type %s json" % kind)
        )
        got = []
        for rd, prefixes in table.items():
            if not isinstance(prefixes, dict):
                continue
            for prefix, route in prefixes.items():
                if not isinstance(route, dict):
                    continue
                hops = sorted(
                    nh.get("ip", "")
                    for p in paths(route)
                    for nh in p.get("nexthops", [])
                )
                got.append((rd, prefix, tuple(hops)))
        out[kind] = sorted(got)
    return out


def check_es_routes(tgen):
    "The spine's segment routes are those recorded after the election."
    got = es_routes(tgen.gears["spine"])
    if got != ES_ROUTES:
        return "segment routes %s, expected %s" % (got, ES_ROUTES)
    return None


def vrrp_oper(leaf):
    out = leaf.vtysh_cmd(
        "show mgmt get-data %s with-config json" % VPLS.format(bd(100)), isjson=True
    )
    for l3vpn in out.get(MODULE, {}).get("l3vpn", []):
        for v in l3vpn.get("vpls", []):
            for a in v.get("irb", {}).get("anycast", []):
                if a["name"] == "gw":
                    return a.get("vrrp", {})
    return {}


def vrrpd_status(leaf, family):
    for vr in leaf.vtysh_cmd("show vrrp json", isjson=True):
        if vr.get("vrid") == GROUP_ID and vr.get("interface") == "vlan100":
            return vr.get("v4" if family == "ipv4" else "v6", {}).get("status")
    return None


def protodown(leaf, dev):
    k = json.loads(leaf.cmd_raises("ip -d -j link show dev %s" % dev))[0]
    return k.get("proto_down", False)


def check_master(tgen, master):
    """master serves both families of the set, the other leaf stands by:
    roles in zebra and vrrpd, protodown, local delivery, the master's
    route of each MAC installed on the backup, and the spine has the set's
    routes from the master only, static, with ESI 0."""
    spine = tgen.gears["spine"]
    for name in LEAVES:
        leaf = tgen.gears[name]
        serving = name == master
        role = "master" if serving else "backup"
        oper = vrrp_oper(leaf)
        for fam in ("ipv4", "ipv6"):
            if oper.get("%s-state" % fam) != role:
                return "%s: %s-state %s, expected %s" % (name, fam, oper, role)
            if vrrpd_status(leaf, fam) != role.capitalize():
                return "%s: vrrpd %s %s, expected %s" % (
                    name,
                    fam,
                    vrrpd_status(leaf, fam),
                    role,
                )
            if protodown(leaf, FAMILY_DEV[fam]) == serving:
                return "%s %s: protodown %s" % (name, FAMILY_DEV[fam], not serving)
            mac = FAMILY_MAC[fam]
            r = check_delivery(leaf, mac, serving, 100)
            if r:
                return r
            if not serving:
                m = zebra_mac(leaf, 100, mac)
                if (
                    not m
                    or m.get("type") != "remote"
                    or m.get("remoteVtep") != LEAF_LO[master]
                ):
                    return "%s: %s is %s, expected remote toward %s" % (
                        name,
                        mac,
                        m,
                        master,
                    )
        routes = [(VMAC4, vip(100)), (VMAC6, vip6(100)), (VMAC6, VLL)]
        if serving:
            r = check_type2(spine, leaf, 100, present=routes, static=True)
        else:
            r = check_type2(spine, leaf, 100, absent=routes)
        if r:
            return r
        if serving:
            for key in routes:
                for p in paths((type2(spine, leaf, 100) or {})[key]):
                    if p.get("esi") not in (None, "00:00:00:00:00:00:00:00:00:00"):
                        return "%s %s: ESI %s" % (name, key, p.get("esi"))
    return None


def check_routed(tgen, via, master):
    """hm sending on its member towards via reaches h1 and h3 routed by
    master only."""
    set_active(tgen, via)
    hm = tgen.gears["hm"]
    other = [n for n in LEAVES if n != master][0]
    for host, target in TARGETS.items():
        expect(ping, hm, target)
        got = echo_routers(tgen, "hm", target, host)
        assert not got.get(unique_mac(other, 200)), "via %s to %s: %s routed %s" % (
            via,
            host,
            other,
            got,
        )
        assert got.get(unique_mac(master, 200)), "via %s to %s: %s routed none %s" % (
            via,
            host,
            master,
            got,
        )


def test_evpn_convergence():
    "VTEPs, sessions and the ES on both leaves, leaf1 is the DF."
    case_convergence(_tgen())


def test_election():
    """Both leaves take the set: leaf1 is master, leaf2 stands by, leaf1
    is still the DF. The segment's routes at the spine are recorded."""
    tgen = _tgen()
    for leaf in LEAVES:
        configure(tgen, leaf)
    expect(check_master, tgen, "leaf1", count=60)
    expect(check_es_both, tgen)
    ES_ROUTES.update(es_routes(tgen.gears["spine"]))
    assert ES_ROUTES["ead"] and ES_ROUTES["es"], ES_ROUTES


@pytest.mark.parametrize("via", ["leaf2", "leaf1"])
def test_forwarding_from_the_segment(via):
    """hm sends towards via (the backup leaf2, then the master): its
    requests to h1 and h3 are routed by leaf1 only."""
    check_routed(_tgen(), via, "leaf1")


def test_failover_and_back():
    """leaf1 at a priority below leaf2's: leaf2 is master, hm's requests
    through either member are routed by leaf2 only. leaf1 back at its
    priority: leaf1 again. The segment, its DF and its routes never change."""
    tgen = _tgen()
    for master, priority in (("leaf2", 50), ("leaf1", None)):
        configure(tgen, "leaf1", priority)
        expect(check_master, tgen, master, count=60)
        for via in LEAVES:
            check_routed(tgen, via, master)
        assert check_es_both(tgen) is None, check_es_both(tgen)
        assert check_es_routes(tgen) is None, check_es_routes(tgen)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
