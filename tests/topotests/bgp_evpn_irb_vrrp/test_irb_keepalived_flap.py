#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The standby of a redundancy-mode external-vrrp set after a flap below
keepalived's devices.

keepalived runs on both gateways, IPv4 and IPv6 in one sync group with
use_vmac, gw1 at priority 200, gw2 at 100. keepalived's devices are never
protodown: what keeps the standby from serving is that they lack the set's
addresses, and zebra's drop filter. A flap of gw2's SVI, of its bridge or of
all ports of the bridge takes keepalived there to FAULT and back to BACKUP.
Then gw2 stands by as before, and has answered for none of the set's
addresses: no ARP reply, neighbor advertisement or echo reply went out of
its SVI. The hosts are routed by gw1 only.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.keepalived import Keepalived, stop_all
from lib.topogen import get_topogen
from lib.topolog import logger

from flap_common import SentWatch, answers_for, flap, sent_with, summary
from keepalived_common import (
    CASES,
    check_hosts,
    check_routed_by,
    check_serving,
    configure_set,
    forget_neighbors,
    host_setup,
)
from vrrp_common import (
    GATEWAYS,
    HOSTS,
    ROUTED_HOST,
    ROUTED_VNI,
    SVI,
    VLL,
    VNI,
    access_port,
    add_svi,
    addr,
    check_vteps,
    expect,
    local_fdb,
    node_dataplane,
    routed_devices,
    start,
    unique_ip,
    unique_ip6,
    unique_mac,
    vip,
    vip6,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PRIORITY = {"gw1": 200, "gw2": 100}
CASE = CASES["dual-stack"]
FLAPS = {
    "svi": (SVI,),
    "bridge": ("bridge",),
    "ports": ("gw2-eth1", "vxlan0"),
}
speakers = {}


def dataplane(node):
    node_dataplane(node)
    if node.name not in GATEWAYS:
        access_port(node, "leaf3-eth2", ROUTED_VNI)
        return
    svi = add_svi(node, VNI, unique_mac(node.name, VNI))
    addr(node, svi, unique_ip(node.name, VNI) + "/24")
    addr(node, svi, unique_ip6(node.name, VNI) + "/64")
    local_fdb(node, unique_mac(node.name, VNI), VNI)
    routed_devices(node)
    # an SVI keeps its IPv6 addresses through the flap, as an operator's
    # network configuration would put them back
    node.cmd_raises("sysctl -w net.ipv6.conf.%s.keep_addr_on_down=1" % svi)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(mod, dataplane, hosts=dict(HOSTS, **ROUTED_HOST))
    host_setup(tgen)
    for gw in GATEWAYS:
        speakers[gw] = Keepalived(tgen.gears[gw])


def teardown_module(_mod):
    stop_all(*speakers.values())
    get_topogen().stop_topology()


def check_standby_flapped(tgen):
    "gw1 holds the set, gw2 stands by, the hosts reach and use gw1."
    for name in CASE.instances:
        speakers["gw1"].wait_state(name, "MASTER")
        speakers["gw2"].wait_state(name, "BACKUP")
    expect(check_serving, tgen, CASE, "gw1", ["gw2"], count=60)
    forget_neighbors(tgen)
    expect(check_hosts, tgen, CASE, "gw1")
    expect(check_routed_by, tgen, CASE, "gw1")


def test_convergence():
    tgen = get_topogen()
    expect(check_vteps, tgen, count=60)
    for gw in GATEWAYS:
        configure_set(tgen.gears[gw], [CASE.anycast()])
    for gw in GATEWAYS:
        insts, groups = CASE.keepalived(PRIORITY[gw])
        speakers[gw].start(insts, groups)
    check_standby_flapped(tgen)


@pytest.mark.parametrize("cause", FLAPS)
def test_standby_serves_nothing_after_flap(cause):
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    gw2 = tgen.gears["gw2"]
    watch = SentWatch(gw2, SVI)
    try:
        flap(gw2, FLAPS[cause], SVI)
        check_standby_flapped(tgen)
    finally:
        sent = watch.stop()
    logger.info(
        "%s: sent with a set's MAC: %s", cause, summary(sent_with(sent, CASE.macs()))
    )
    answered = answers_for(sent, (vip(VNI), vip6(VNI), VLL))
    assert not answered, "gw2 answered for the set: %s" % summary(answered)
