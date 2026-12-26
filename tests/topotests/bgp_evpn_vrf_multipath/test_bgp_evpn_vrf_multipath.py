#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Multipath in a VRF between EVPN IP prefix routes and routes of a neighbor in
the VRF, and between EVPN routes with two L3VNIs. The label field of an EVPN
route holds the VNI, which is no MPLS label: whatever its number is, the paths
are ways of one route.

    gw1 (AS 65002, L3VNI 2234) --+
                                 +-- leaf (AS 65001, L3VNI 2234) -- ce (AS 65003)
    gw2 (AS 65002, L3VNI 2236) --+

The two numbers differ in the bit that marks a received MPLS label as valid:
2234 has it, 2236 has not. ce is a neighbor of the leaf in Vrf1, without EVPN.
Every prefix has two ways on the leaf:

    10.1.0.0/24  gw1 (VNI 2234) and ce
    10.2.0.0/24  gw2 (VNI 2236) and ce
    10.3.0.0/24  gw1 (VNI 2234) and gw2 (VNI 2236)

The leaf has one VXLAN device for all VNIs. A route in its own L3VNI goes over
the SVI of it, one in another VNI with that VNI over the VXLAN device.
"""

import json
import os
import sys
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

VRF = "Vrf1"

# name: VTEP, L3VNI, MAC of the SVI
VTEPS = {
    "leaf": ("192.168.10.1", 2234, "02:00:00:00:00:01"),
    "gw1": ("192.168.10.2", 2234, "02:00:00:00:00:02"),
    "gw2": ("192.168.10.3", 2236, "02:00:00:00:00:03"),
}

# (device, gateway, VNI of the encapsulation) of the leaf's kernel next hops
BY_GW1 = ("vlan10", "192.168.10.2", None)
BY_GW2 = ("vxlan48", "192.168.10.3", 2236)
BY_CE = ("leaf-eth1", "192.168.20.2", None)

WAYS = {
    "10.1.0.0/24": [BY_GW1, BY_CE],
    "10.2.0.0/24": [BY_GW2, BY_CE],
    "10.3.0.0/24": [BY_GW1, BY_GW2],
}


def build_topo(tgen):
    for name in (*VTEPS, "ce"):
        tgen.add_router(name)
    switch = tgen.add_switch("s1")
    for name in VTEPS:
        switch.add_link(tgen.gears[name])
    tgen.add_link(tgen.gears["leaf"], tgen.gears["ce"], "leaf-eth1", "ce-eth0")


def dataplane(router, vtep, vni, mac):
    "Vrf1 with an SVI on a VLAN aware bridge and one VXLAN device for all VNIs"
    for command in (
        "sysctl -qw net.ipv4.conf.all.rp_filter=0",
        "sysctl -qw net.ipv4.conf.default.rp_filter=0",
        "ip link add %s type vrf table 1001" % VRF,
        "ip link set dev %s up" % VRF,
        "ip link add br0 type bridge stp_state 0 vlan_filtering 1",
        "ip link add vxlan48 type vxlan dstport 4789 local %s nolearning external"
        % vtep,
        "ip link set dev vxlan48 master br0",
        "bridge link set dev vxlan48 vlan_tunnel on learning off",
        "bridge vlan add vid 10 dev br0 self",
        "bridge vlan add vid 10 dev vxlan48",
        "bridge vlan add vid 10 dev vxlan48 tunnel_info id %d" % vni,
        "ip link set dev br0 up",
        "ip link set dev vxlan48 up",
        "ip link add link br0 name vlan10 address %s type vlan id 10" % mac,
        "ip link set dev vlan10 master %s" % VRF,
        "ip link set dev vlan10 up",
    ):
        router.cmd_raises(command)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for name, values in VTEPS.items():
        dataplane(tgen.gears[name], *values)
    tgen.gears["leaf"].cmd_raises("ip link set dev leaf-eth1 master %s" % VRF)

    for name, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, name, "frr.conf"))
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def _keep_ids(pairs):
    """A JSON object of `ip -j nexthop` with its "id" as a list "ids": an older
    iproute2 prints the VNI of an encapsulation under the same key as the next
    hop's own id"""
    entry = {}
    for key, value in pairs:
        if key == "id":
            entry.setdefault("ids", []).append(value)
        else:
            entry[key] = value
    return entry


def _encap_vni(entry):
    encap = entry.get("encap")
    if isinstance(encap, dict):
        return encap["ids"][0]
    return entry["ids"][-1] if encap else None


def kernel_ways(router, prefix):
    "The next hops of the kernel's route, sorted: (device, gateway, VNI)"
    routes = json.loads(
        router.cmd_raises("ip -4 -j route show vrf %s %s" % (VRF, prefix)) or "[]"
    )
    if not routes:
        return []

    def leaves(nhid):
        out = router.cmd_raises("ip -j nexthop get id %d" % nhid)
        entry = json.loads(out, object_pairs_hook=_keep_ids)[0]
        if "group" not in entry:
            return [entry]
        return [leaf for member in entry["group"] for leaf in leaves(member["ids"][0])]

    return sorted(
        (entry.get("dev"), entry.get("gateway"), _encap_vni(entry))
        for entry in leaves(routes[0]["nhid"])
    )


def check_paths(router, prefix):
    "bgpd has both paths, whether they are multipaths or not"
    out = router.vtysh_cmd(
        "show bgp vrf %s ipv4 unicast %s json" % (VRF, prefix), isjson=True
    )
    got = sorted(
        nexthop["ip"]
        for path in out.get("paths", [])
        for nexthop in path.get("nexthops", [])
        if path.get("valid")
    )
    want = sorted(way[1] for way in WAYS[prefix])
    return None if got == want else "%s: paths by %s, expected %s" % (prefix, got, want)


@pytest.mark.parametrize("prefix", WAYS)
def test_both_ways(prefix):
    "The kernel's route has a next hop for each path, whatever the VNIs are"
    leaf = get_topogen().gears["leaf"]
    _, result = topotest.run_and_expect(
        partial(check_paths, leaf, prefix), None, count=60, wait=1
    )
    assert result is None, result
    want = sorted(WAYS[prefix])
    _, got = topotest.run_and_expect(
        partial(kernel_ways, leaf, prefix), want, count=20, wait=1
    )
    assert got == want, "%s: the kernel has %s, expected %s" % (prefix, got, want)


def router_mac(router):
    """What frames to gw1 in the leaf's own L3VNI need: the neighbor of its VTEP
    on the SVI and the row of its router MAC on the VXLAN device"""
    vtep, _, mac = VTEPS["gw1"]
    neighs = json.loads(router.cmd_raises("ip -j neigh show dev vlan10") or "[]")
    if not any(n.get("dst") == vtep and n.get("lladdr") == mac for n in neighs):
        return "no neighbor %s with %s: %s" % (vtep, mac, neighs)
    rows = json.loads(router.cmd_raises("bridge -j fdb show dev vxlan48") or "[]")
    if not any(r.get("mac") == mac and r.get("dst") == vtep for r in rows):
        return "no row of %s to %s: %s" % (mac, vtep, rows)
    return None


def test_the_way_without_evpn_goes_and_returns():
    """The way over EVPN keeps its router MAC beside a next hop without one,
    alone and when that one comes back"""
    tgen = get_topogen()
    leaf, ce = tgen.gears["leaf"], tgen.gears["ce"]
    prefix = "10.1.0.0/24"
    network = (
        "/frr-vrf:vrf[name='default']/frr-bgp:bgp/address-family/ipv4-unicast"
        "/network[prefix='%s']" % prefix
    )

    def ways(want):
        want = sorted(want)
        _, got = topotest.run_and_expect(
            partial(kernel_ways, leaf, prefix), want, count=30, wait=1
        )
        assert got == want, "%s: the kernel has %s, expected %s" % (prefix, got, want)
        _, result = topotest.run_and_expect(
            partial(router_mac, leaf), None, count=20, wait=1
        )
        assert result is None, result

    ways([BY_GW1, BY_CE])
    edit_ok(ce, "remove", network)
    ways([BY_GW1])
    edit_ok(ce, "merge", network, {"frr-bgp:network": [{"prefix": prefix}]})
    ways([BY_GW1, BY_CE])


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
