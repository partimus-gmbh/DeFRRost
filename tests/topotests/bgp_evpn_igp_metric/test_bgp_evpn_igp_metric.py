#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A tenant follows the IGP metric to the VTEPs of its routes. Two leaves announce
one prefix of the tenant and one host of a bridge domain:

                 +-- pe2 (10.0.0.2)
    leaf --------+
    (10.0.0.1)   +-- pe3 (10.0.0.3)

OSPF leads to the loopbacks. The cost of the leaf's link to pe2 changes and
nothing else: no route of pe2 or pe3 does.

- 192.168.7.0/24, an EVPN IP prefix route of both. The kernel's route of the
  tenant leads to the leaf that is nearer.
- The host behind both. EVPN decides over a host by its sequence number and
  then by the lower next hop, before any metric: the kernel's row stays with
  pe2.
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
from lib.mgmt_edit import config
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.ospfd]

PREFIX = "192.168.7.0/24"
HOST = "02:00:00:00:77:01"
PE2 = "10.0.0.2"
PE3 = "10.0.0.3"

VTEPS = {"leaf": "10.0.0.1", "pe2": PE2, "pe3": PE3}


def build_topo(tgen):
    for name in VTEPS:
        tgen.add_router(name)
    gears = tgen.gears
    tgen.add_link(gears["leaf"], gears["pe2"], "leaf-eth0", "pe2-eth0")
    tgen.add_link(gears["leaf"], gears["pe3"], "leaf-eth1", "pe3-eth0")


def dataplane(router, vtep):
    "The tenant RED with its L3VNI 4000, and the bridge domain of VNI 100"
    commands = ["ip link add RED type vrf table 1001", "ip link set dev RED up"]
    for vni in (100, 4000):
        commands += [
            "ip link add br%d type bridge stp_state 0" % vni,
            "ip link set dev br%d master RED addrgenmode none" % vni,
            "ip link add vxlan%d type vxlan id %d dstport 4789 local %s nolearning"
            % (vni, vni, vtep),
            "ip link set dev vxlan%d master br%d addrgenmode none" % (vni, vni),
            "bridge link set dev vxlan%d learning off neigh_suppress on" % vni,
            "ip link set dev br%d up" % vni,
            "ip link set dev vxlan%d up" % vni,
        ]
    for command in commands:
        router.cmd_raises(command)


def host_behind(router):
    "HOST at a port of the bridge domain, as the bridge learned it"
    for command in (
        "ip link set dev br100 type bridge ageing_time 360000",
        "ip link add host0 type dummy",
        "ip link set dev host0 master br100 addrgenmode none",
        "ip link set dev host0 up",
        "bridge fdb add %s dev host0 master dynamic" % HOST,
    ):
        router.cmd_raises(command)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name, vtep in VTEPS.items():
        dataplane(tgen.gears[name], vtep)
    for name, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, name, "frr.conf"))
    tgen.start_router()
    for name in ("pe2", "pe3"):
        host_behind(tgen.gears[name])


def teardown_module(_mod):
    get_topogen().stop_topology()


def cost(value):
    "The cost of the leaf's link to pe2, that to pe3 has 20"
    config(
        get_topogen().gears["leaf"],
        "configure terminal\ninterface leaf-eth0\nip ospf cost %d\nend\n" % value,
    )


def underlay_metric(leaf, vtep):
    "The metric of zebra's route to vtep"
    routes = leaf.vtysh_cmd("show ip route %s/32 json" % vtep, isjson=True)
    return [
        route["metric"]
        for route in routes.get("%s/32" % vtep, [])
        if route.get("selected") and route["protocol"] == "ospf"
    ]


def bgp_metrics(leaf):
    "The VTEP and the metric of each path of PREFIX in the tenant, with the best one"
    out = leaf.vtysh_cmd("show bgp vrf RED ipv4 unicast %s json" % PREFIX, isjson=True)
    return {
        path["nexthops"][0]["ip"]: (
            path["nexthops"][0].get("metric"),
            path.get("bestpath", {}).get("overall", False),
        )
        for path in out.get("paths", [])
    }


def kernel_vteps(leaf):
    "The gateways of the kernel's route of PREFIX"

    def of_hop(nhid):
        entry = json.loads(leaf.cmd_raises("ip -j nexthop get id %d" % nhid))[0]
        if "group" not in entry:
            return [entry["gateway"]]
        return [vtep for member in entry["group"] for vtep in of_hop(member["id"])]

    routes = json.loads(leaf.cmd_raises("ip -j route show vrf RED %s" % PREFIX) or "[]")
    return [vtep for route in routes for vtep in of_hop(route["nhid"])]


def host_vteps(leaf):
    "Where the kernel sends frames to HOST"
    rows = json.loads(leaf.cmd_raises("bridge -j fdb show dev vxlan100") or "[]")
    return [row["dst"] for row in rows if row["mac"] == HOST and "dst" in row]


def expect(function, want, what, seconds=30):
    _, got = topotest.run_and_expect(function, want, count=seconds, wait=1)
    assert got == want, "%s: %s, expected %s" % (what, got, want)


def follows(to_pe2, vtep):
    "With this cost of the link to pe2 the kernel's route leads to vtep"
    leaf = get_topogen().gears["leaf"]
    expect(partial(underlay_metric, leaf, PE2), [to_pe2], "zebra's metric to pe2")
    expect(partial(underlay_metric, leaf, PE3), [20], "zebra's metric to pe3")
    want = {PE2: (to_pe2, vtep == PE2), PE3: (20, vtep == PE3)}
    expect(partial(bgp_metrics, leaf), want, "the paths of RED")
    expect(partial(kernel_vteps, leaf), [vtep], "the kernel's route in RED")
    expect(partial(host_vteps, leaf), [PE2], "the kernel's row of the host")


def test_the_near_leaf():
    "Both leaves have the prefix, the one with the lower metric gets it"
    follows(10, PE2)


def test_the_metric_grows():
    "The way to pe2 is longer than that to pe3 now, and only that changed"
    cost(30)
    follows(30, PE3)


def test_the_metric_shrinks():
    "And back"
    cost(10)
    follows(10, PE2)


def test_the_metric_changes_and_the_order_stays():
    "The nearer leaf stays the nearer one: the new metric is shown, the route stays"
    cost(15)
    follows(15, PE2)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s", *sys.argv[1:]]))
