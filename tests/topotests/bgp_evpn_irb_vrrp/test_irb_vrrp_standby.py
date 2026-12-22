#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What a VRRP backup does with packets to the virtual MAC and to the gateway's
address, with an L3VNI in the tenant's VRF.

The topology is that of vrrp_common.py, gw1 at priority 150 (master), gw2 at
100, and the VRF t10 is an IP-VRF with the L3VNI 4000 on both gateways.

- A gateway without the role has a host route to each of the set's addresses,
  over the L3VNI to the master. It moves with the role.
- The host behind the backup reaches the gateway's own address, and a direct
  question to the virtual MAC is answered. Both go over the bridge to the
  master.
- A leaf that still sends the virtual MAC to the backup loses its packets:
  the backup does not route them, and does not send them back to the fabric.
"""

import json
import os
import signal
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.topogen import get_topogen

from vrrp_common import (
    GATEWAYS,
    HOSTS,
    NODE_LO,
    ROOT,
    ROUTED_HOST,
    ROUTED_VNI,
    VNI,
    VRRP_MAC4,
    access_port,
    add_svi,
    check_master,
    check_vteps,
    edit_ok,
    expect,
    gateway_dataplane,
    gateway_services,
    node_dataplane,
    start,
    unique_mac,
    vip,
    vip6,
    vrrp_set,
)
from irb_edge_common import echo_routers, ip_vrf, ping, vni_map

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

PRIORITY = {"gw1": 150, "gw2": 100}
H4 = ROUTED_HOST["h4"]["ip"]
L3VNI = 4000
ZEBRA_PID = "/var/run/frr/zebra.pid"
SYS_MAC = {"gw1": "02:be:ef:00:01:a0", "gw2": "02:be:ef:00:02:a0"}


def dataplane(node):
    if node.name in GATEWAYS:
        gateway_dataplane(node)
        vni_map(node, L3VNI)
        node.cmd_raises("bridge vlan add vid %d dev bridge self" % L3VNI)
        add_svi(node, L3VNI, SYS_MAC[node.name])
    else:
        node_dataplane(node)
        access_port(node, "leaf3-eth2", ROUTED_VNI)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, dataplane, vrrpd=GATEWAYS, hosts=dict(HOSTS, **ROUTED_HOST))


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def _configure(node, priority):
    data = gateway_services(node.name, sets=[vrrp_set({"priority": priority})])
    edit_ok(node, "merge", ROOT, data)


def _host_routes(node):
    "The next hops of node's installed host routes to the set's addresses"
    found = {}
    for command, prefix in (("ip", vip(VNI) + "/32"), ("ipv6", vip6(VNI) + "/128")):
        out = node.vtysh_cmd(
            "show %s route vrf t10 %s json" % (command, prefix), isjson=True
        )
        found[prefix] = sorted(
            {
                hop.get("ip", "").replace("::ffff:", "")
                for route in out.get(prefix, [])
                if route.get("installed") and route.get("protocol") == "bgp"
                for hop in route["nexthops"]
            }
        )
    return found


def _check_host_routes(tgen, master):
    for name in GATEWAYS:
        want = [] if name == master else [NODE_LO[master]]
        got = _host_routes(tgen.gears[name])
        if any(hops != want for hops in got.values()):
            return "%s: host routes %s, expected %s" % (name, got, want)
    return None


def test_config():
    "Both gateways take the set and the L3VNI, gw1 is master of both families"
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)
    for name in GATEWAYS:
        ip_vrf(tgen.gears[name], L3VNI, NODE_LO[name], ("ipv4",))
        _configure(tgen.gears[name], PRIORITY[name])
    expect(check_master, tgen, "gw1", count=60)
    for host in ("h1", "h2", "h3"):
        expect(ping, tgen.gears[host], H4)


def test_host_route_to_the_gateway_follows_the_master():
    "The backup has it over the L3VNI, the master has the address itself"
    tgen = _tgen()
    expect(_check_host_routes, tgen, "gw1", count=30)
    _configure(tgen.gears["gw1"], 50)
    try:
        expect(check_master, tgen, "gw2", count=60)
        expect(_check_host_routes, tgen, "gw2", count=30)
    finally:
        _configure(tgen.gears["gw1"], PRIORITY["gw1"])
    expect(check_master, tgen, "gw1", count=60)
    expect(_check_host_routes, tgen, "gw1", count=30)


def test_gateway_answers_behind_the_backup():
    """h2 reaches the gateway's own address, and its question to the virtual
    MAC alone is answered: its neighbor entry stays good"""
    tgen = _tgen()
    h2 = tgen.gears["h2"]
    expect(check_master, tgen, "gw1", count=60)
    expect(ping, h2, vip(VNI))
    h2.cmd_raises(
        "ip neigh replace %s lladdr %s dev h2-eth0 nud probe" % (vip(VNI), VRRP_MAC4)
    )

    def state():
        out = h2.cmd_raises("ip -j neigh show %s dev h2-eth0" % vip(VNI))
        return [row["state"] for row in json.loads(out)]

    # shorter than the time of the direct questions
    _, got = topotest.run_and_expect(state, [["REACHABLE"]], count=10, wait=0.2)
    assert got == [["REACHABLE"]]


def test_leaf_that_sends_the_mac_to_the_backup():
    """leaf3's entry for the virtual MAC leads to gw2: h3 reaches nobody, and
    no gateway routes. With the entry of the master's route it does"""
    tgen = _tgen()
    leaf3, h3 = tgen.gears["leaf3"], tgen.gears["h3"]
    expect(check_master, tgen, "gw1", count=60)
    expect(ping, h3, H4)
    entry = "bridge fdb replace %s dev vxlan0 dst %%s src_vni %d self static" % (
        VRRP_MAC4,
        VNI,
    )

    def leads_to():
        rows = json.loads(leaf3.cmd_raises("bridge -j fdb show dev vxlan0"))
        return [r["dst"] for r in rows if r["mac"] == VRRP_MAC4 and r.get("dst")]

    assert leads_to() == [NODE_LO["gw1"]]
    # zebra puts a row of its own back
    assert leaf3.signal_locked_pidfile(ZEBRA_PID, signal.SIGSTOP)
    try:
        leaf3.cmd_raises(entry % NODE_LO["gw2"])
        assert echo_routers(tgen, "h3", H4, "h4") == {}
        assert leads_to() == [NODE_LO["gw2"]]
    finally:
        leaf3.cmd_raises(entry % NODE_LO["gw1"])
        leaf3.signal_locked_pidfile(ZEBRA_PID, signal.SIGCONT)
    expect(ping, h3, H4)
    assert echo_routers(tgen, "h3", H4, "h4") == {unique_mac("gw1", ROUTED_VNI): 5}


def test_memory_leaks():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
