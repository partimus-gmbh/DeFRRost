#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A macvlan zebra held for a vrrp set of frr-services, once the set lets it go.

- A group is gone and the operator cleared the protodown it left: a set takes
  the device and lets it go, it is up.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.topogen import get_topogen

from vrrp_common import (
    GATEWAYS,
    SVI,
    VRRP_MODE,
    add_macvlan,
    check_protodown,
    check_vteps,
    expect,
    gateway_dataplane,
    holds,
    node_dataplane,
    protodown,
    start,
    vrrpd_router,
)
from vrrp_group_common import (
    GROUP_DEV,
    GROUP_MAC,
    VRID,
    check_group,
    check_group_down,
    group,
    group_device,
    no_group,
)
from vrrp_mac_common import (
    MAC_N,
    Layout,
    Setting,
    check_node,
    configure,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

SET_VRID = 20

# a set with another VRID on the device with the group's MAC
ON_GROUP = Setting(
    Layout(GROUP_MAC["ipv4"], MAC_N, vrid=SET_VRID, dev4=GROUP_DEV, dev6="new6"),
    mac4=GROUP_MAC["ipv4"],
    mac6=MAC_N,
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
    "The topology. Each test sets up its own state: one that failed skips no other."
    return get_topogen()


@pytest.fixture(autouse=True)
def clean():
    "Each test starts and ends without a set, a group and their devices."
    yield
    tgen = get_topogen()
    for gw in GATEWAYS:
        node = tgen.gears[gw]
        if vrrpd_router(node, VRID, services=False) is not None:
            no_group(node)
        configure(tgen, gw, [])
        for dev in (GROUP_DEV, "new4", "new6"):
            node.cmd("ip link del dev %s" % dev)


def test_evpn_convergence():
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)
    for gw in GATEWAYS:
        configure(tgen, gw, [])


@pytest.mark.parametrize("vrrpd", ["runs", "stopped"])
def test_cleared_reason_stays_cleared_after_a_set(vrrpd):
    """The group is deleted and leaves its device protodown. The operator
    clears flag and reason, the device is up. A set takes the device and goes:
    the device is up again, nobody asks for protodown any more."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    group_device(gw1)
    add_macvlan(gw1, "new6", SVI, MAC_N, mode=VRRP_MODE)
    group(gw1, 50)
    expect(check_group, gw1, "Master", count=60)
    no_group(gw1)
    expect(check_group_down, gw1)
    gw1.cmd_raises("ip link set dev %s protodown_reason 7 off" % GROUP_DEV)
    gw1.cmd_raises("ip link set dev %s protodown off" % GROUP_DEV)
    expect(check_protodown, gw1, GROUP_DEV, False)
    holds(lambda: check_protodown(gw1, GROUP_DEV, False), seconds=3)
    if vrrpd == "stopped":
        kill_router_daemons(tgen, "gw1", ["vrrpd"], save_config=False)
    try:
        configure(tgen, "gw1", [ON_GROUP.set(150)])
        if vrrpd == "runs":
            expect(check_node, gw1, ON_GROUP.lay, "master", count=60)
        else:
            expect(check_protodown, gw1, GROUP_DEV)
        configure(tgen, "gw1", [])

        def let_go():
            reason = protodown(gw1, GROUP_DEV)[2] or ""
            if "services" in reason:
                return "gw1: the set has the device"
            if vrrpd == "runs" and vrrpd_router(gw1, SET_VRID, services=True):
                return "gw1: the set's router is there"
            return None

        expect(let_go)
        # zebra lets the device go after it told vrrpd
        holds(lambda: check_protodown(gw1, GROUP_DEV, False), seconds=6)
    finally:
        if vrrpd == "stopped":
            start_router_daemons(tgen, "gw1", ["vrrpd"])


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
