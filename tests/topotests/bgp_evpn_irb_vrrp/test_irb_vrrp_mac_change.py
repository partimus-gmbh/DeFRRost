#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The virtual MACs of a redundancy-mode vrrp set change while it runs, vrrpd
on both gateways, a dual-stack set, gw1 at priority 150 and gw2 at 100.

- The group-id changes and the operator gives the set's macvlans the new
  VRRP MACs in place, the device first or the commit first. On a set that is
  disabled, whose devices are protodown, and on a master. The set elects at
  the new group-id with the new MACs, and back.
"""

import os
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
    GROUP_ID,
    ROOT,
    VNI,
    check_vteps,
    edit_ok,
    expect,
    gateway_dataplane,
    gateway_services,
    node_dataplane,
    set_leaf,
    start,
    vrrp_set,
)
from vrrp_mac_common import (
    SET_LEAF,
    Layout,
    check_node,
    check_set,
    set_admin,
    set_device_mac,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PRIORITY = {"gw1": 150, "gw2": 100}
NEW_GROUP = 3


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


def in_place(node, first, lay, commit):
    """The devices of lay get its MACs in place and commit() configures them,
    first (device, commit) before the other."""
    if first == "commit":
        commit()
    for dev, mac in lay.devices().items():
        set_device_mac(node, dev, mac)
    if first == "device":
        commit()


#
# tests
#


def test_evpn_convergence():
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


def test_config():
    tgen = _tgen()
    for gw in GATEWAYS:
        edit_ok(
            tgen.gears[gw],
            "merge",
            ROOT,
            gateway_services(gw, sets=[vrrp_set({"priority": PRIORITY[gw]})]),
        )
    expect(check_set, tgen, "gw1", Layout(), count=60)


@pytest.mark.parametrize("first", ["device", "commit"])
@pytest.mark.parametrize("state", ["disabled", "master"])
def test_group_id_in_place(state, first):
    """gw1 alone runs the set. The group-id and the MACs of gw1's devices
    change in place, on the disabled set or on the master: gw1 is master at
    the new group-id under the new MACs. The same way back."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    group2 = Layout()
    set_admin(tgen.gears["gw2"], "disable")
    expect(check_set, tgen, "gw1", group2, other="initialize", count=60)

    for vrid in (NEW_GROUP, GROUP_ID):
        lay = Layout(vrid=vrid)
        old = Layout(vrid=GROUP_ID if vrid == NEW_GROUP else NEW_GROUP)
        if state == "disabled":
            set_admin(gw1, "disable")
            expect(check_node, gw1, old, "initialize", count=30)
        in_place(
            gw1,
            first,
            lay,
            lambda vrid=vrid: set_leaf(gw1, VNI, SET_LEAF + "vrrp/group-id", vrid),
        )
        if state == "disabled":
            expect(check_node, gw1, lay, "initialize", count=30)
            set_admin(gw1, "enable")
        expect(
            check_set,
            tgen,
            "gw1",
            lay,
            other="initialize",
            other_lay=group2,
            count=60,
        )

    set_admin(tgen.gears["gw2"], "enable")
    expect(check_set, tgen, "gw1", group2, count=60)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
