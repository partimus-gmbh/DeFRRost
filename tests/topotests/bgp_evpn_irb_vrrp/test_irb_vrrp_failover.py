#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The ways a master of a redundancy-mode vrrp set stops, vrrpd on both
gateways, gw1 at priority 150 (master), gw2 at 100.

Each cause moves both families to gw2, and once it is over gw1 takes them
back (preempt): vrrpd stopped (SIGTERM, priority 0) and killed (SIGKILL,
zebra holds the devices once the client closes, gw2 waits the master down
interval), zebra restarted on the backup (the master stays), bgpd stopped
on the master (bgpd is not connected: zebra withdraws the binding), the
domain at admin-state disable on the master (the same). After each, one
node advertises the set's MACs, the master. The old master's withdraw held
at the spine across a failover: the spine has both routes for a moment,
then only the new master's. The advertisements dropped both ways: both
gateways are master of both families and advertise, released: one master.
The causes covered by the election module (vrrpd killed and started, zebra
restarted on the master, a device gone) are not repeated here.
"""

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
    FAMILIES,
    GATEWAYS,
    NODE_LO,
    ROOT,
    ROUTED_VNI,
    VMAC4_200,
    VNI,
    VRRP_MAC4,
    VRRP_MAC6,
    check_held,
    check_master,
    check_role,
    check_routes,
    check_standby,
    check_type2,
    check_vteps,
    edit_ok,
    expect,
    gateway_dataplane,
    gateway_services,
    node_dataplane,
    set_leaf,
    start,
    vip,
    vrrp_oper,
    vrrp_set,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PRIORITY = {"gw1": 150, "gw2": 100}
DOMAIN_ADMIN = "/frr-services:services/domain[name='dc']/transport/vxlan/admin-state"
DROP = (
    "protocol ip pref 8 u32 match ip protocol 112 0xff action drop",
    "protocol ipv6 pref 9 u32 match ip6 protocol 112 0xff action drop",
)


def dataplane(node):
    if node.name in GATEWAYS:
        gateway_dataplane(node)
    else:
        node_dataplane(node)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, dataplane, vrrpd=GATEWAYS)


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def check_unbound(node, detail):
    """Both instances of the set on node are in initialize, not bound,
    with detail in the reason, and the devices held."""
    oper = vrrp_oper(node)
    for fam in FAMILIES:
        if oper.get("%s-state" % fam) != "initialize":
            return "%s: %s" % (node.name, oper)
    if detail not in oper.get("state-detail", ""):
        return "%s: state-detail %r, expected %r in it" % (
            node.name,
            oper.get("state-detail"),
            detail,
        )
    return check_held(node)


def daemon_gone(node, daemon):
    out = node.cmd("vtysh -d %s -c 'show version' 2>&1" % daemon)
    return None if "is not running" in out or "Exiting" in out else out


def stop_daemon(node, daemon):
    "End daemon on node with SIGTERM, as an operator stops it."
    assert node.signal_locked_pidfile("/var/run/frr/%s.pid" % daemon, signal.SIGTERM)
    expect(daemon_gone, node, daemon)


def test_evpn_convergence():
    "Every node sees the other two as remote VTEPs on both VNIs."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


def test_config():
    "Both gateways take the set, gw1 is master of both families."
    tgen = _tgen()
    for gw in GATEWAYS:
        edit_ok(
            tgen.gears[gw],
            "merge",
            ROOT,
            gateway_services(gw, sets=[vrrp_set({"priority": PRIORITY[gw]})]),
        )
    expect(check_master, tgen, "gw1", count=60)


def test_master_vrrpd_stopped():
    """vrrpd stopped on gw1 (SIGTERM): it sends priority 0, gw2 is master
    at once, gw1 stands by with "vrrpd is not connected". Started again,
    gw1 takes over."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    stop_daemon(gw1, "vrrpd")
    expect(check_standby, gw1)
    expect(check_role, tgen.gears["gw2"], "master", count=10)
    error = gw1.net.startRouterDaemons(["vrrpd"], replay_config=False)
    assert error == "", error
    expect(check_master, tgen, "gw1", count=60)


def test_master_vrrpd_killed():
    """vrrpd killed on gw1 (SIGKILL): no priority 0 goes out, zebra holds
    gw1's devices when the client closes, gw2 is master after the master
    down interval. Started again, gw1 takes over."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    gw1.net.killRouterDaemons(["vrrpd"])
    expect(check_standby, gw1)
    expect(check_held, gw1)
    expect(check_role, tgen.gears["gw2"], "master", count=20)
    error = gw1.net.startRouterDaemons(["vrrpd"], replay_config=False)
    assert error == "", error
    expect(check_master, tgen, "gw1", count=60)


def test_backup_zebra_restart():
    """zebra restarts on the backup gw2: gw1 stays master throughout, gw2
    comes back as backup with its devices held."""
    tgen = _tgen()
    gw2 = tgen.gears["gw2"]
    gw2.net.killRouterDaemons(["zebra"])
    assert check_role(tgen.gears["gw1"], "master") is None
    error = gw2.net.startRouterDaemons(["zebra"])
    assert error == "", error
    expect(check_master, tgen, "gw1", count=60)


def test_master_bgpd_stopped():
    """bgpd stopped on gw1: nothing can advertise, zebra withdraws the binding
    of the set, gw1's instances end (priority 0) and gw2 is master and
    advertises. bgpd started again, gw1 is bound and takes over."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    stop_daemon(gw1, "bgpd")
    try:
        expect(check_unbound, gw1, "bgpd is not connected")
        expect(check_role, tgen.gears["gw2"], "master", count=10)
        expect(
            check_routes,
            tgen.gears["spine"],
            tgen.gears["gw2"],
            {ROUTED_VNI: [VMAC4_200], VNI: [VRRP_MAC4, VRRP_MAC6]},
        )
    finally:
        error = gw1.net.startRouterDaemons(["bgpd"])
    assert error == "", error
    expect(check_vteps, tgen, count=60)
    expect(check_master, tgen, "gw1", count=90)


def test_master_domain_disable():
    """The domain at admin-state disable on gw1: zebra withdraws the
    binding, gw2 is master. Enabled again, gw1 takes over."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    edit_ok(
        gw1,
        "merge",
        ROOT,
        {
            "frr-services:services": {
                "domain": [
                    {
                        "name": "dc",
                        "transport": {"vxlan": {"admin-state": "disable"}},
                    }
                ]
            }
        },
    )
    try:
        expect(check_unbound, gw1, "domain dc is down")
        expect(check_role, tgen.gears["gw2"], "master", count=10)
    finally:
        edit_ok(gw1, "remove", DOMAIN_ADMIN)
    expect(check_master, tgen, "gw1", count=90)


def block_bgp(node, peer_ip, block):
    """Drop, or stop dropping, the TCP traffic (BGP) node receives from
    peer_ip."""
    dev = "%s-eth0" % node.name
    if block:
        node.cmd_raises("tc qdisc replace dev %s clsact" % dev)
        node.cmd_raises(
            "tc filter add dev %s ingress protocol ip prio 1 u32"
            " match ip src %s/32 match ip protocol 6 0xff action drop" % (dev, peer_ip)
        )
    else:
        node.cmd_raises("tc filter del dev %s ingress prio 1" % dev)


def test_failover_with_held_withdraw():
    """gw1's BGP held at the spine while gw1 gives the role up (admin-state
    disable): the spine has gw2's route of the set's IPv4 address while
    gw1's is still there. Once gw1's withdraw comes through only gw2
    advertises. Enabled again, gw1 takes over."""
    tgen = _tgen()
    spine, gw1, gw2 = tgen.gears["spine"], tgen.gears["gw1"], tgen.gears["gw2"]
    path = "irb/anycast[name=gw]/vrrp/admin-state"
    route = [(VRRP_MAC4, vip(VNI))]
    block_bgp(spine, NODE_LO["gw1"], True)
    try:
        set_leaf(gw1, VNI, path, "disable")
        expect(check_type2, spine, gw2, VNI, present=route, count=10)
        assert (
            check_type2(spine, gw1, VNI, present=route) is None
        ), "the withdraw of gw1 was not held"
    finally:
        block_bgp(spine, NODE_LO["gw1"], False)
    expect(
        check_routes,
        spine,
        gw1,
        {ROUTED_VNI: [VMAC4_200]},
        count=60,
    )
    set_leaf(gw1, VNI, path, "enable")
    expect(check_master, tgen, "gw1", count=60)


def test_two_masters_forced_and_released():
    """The advertisements dropped both ways: both gateways are master of
    both families and advertise the set's MACs. Passed again, gw1 alone."""
    tgen = _tgen()
    spine = tgen.gears["spine"]
    for gw in GATEWAYS:
        node = tgen.gears[gw]
        node.cmd_raises("tc qdisc add dev vxlan0 clsact")
        for f in DROP:
            node.cmd_raises("tc filter add dev vxlan0 ingress %s" % f)

    def check():
        for gw in GATEWAYS:
            r = check_role(tgen.gears[gw], "master")
            if r:
                return r
            r = check_routes(
                spine,
                tgen.gears[gw],
                {ROUTED_VNI: [VMAC4_200], VNI: [VRRP_MAC4, VRRP_MAC6]},
            )
            if r:
                return r
        return None

    try:
        expect(check, count=60)
    finally:
        for gw in GATEWAYS:
            tgen.gears[gw].cmd_raises("tc qdisc del dev vxlan0 clsact")
    expect(check_master, tgen, "gw1", count=60)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
