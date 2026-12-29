#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The protodown of the macvlans of a vrrp set, around the set and its vrrpd.

- A device that was up before a set took it is up after the set went, with
  vrrpd running and without.
- sharpd asks for protodown of such a device and withdraws it: it is up.
- A device made anew under the name of one that was held is up.
- Another program takes FRR's reason off a backup's device: it is held again.
- The backup's vrrpd hangs while zebra starts anew: its devices stay down.
- The backup's SVI and macvlans leave the VRF and come back: held, one master.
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
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.topogen import get_topogen

from vrrp_common import (
    GATEWAYS,
    ROOT,
    SVI,
    VLL,
    VNI,
    VPLS,
    VRRP_DEV4,
    VRRP_DEV6,
    VRRP_MAC4,
    VRRP_MODE,
    add_macvlan,
    addr,
    bd,
    check_held,
    check_master,
    check_protodown,
    check_role,
    check_vteps,
    edit_ok,
    expect,
    gateway_dataplane,
    gateway_services,
    holds,
    node_dataplane,
    protodown,
    start,
    unique_ip,
    unique_ip6,
    vip,
    vip6,
    vrrp_set,
    vrrpd_router,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PRIORITY = {"gw1": 150, "gw2": 100}
DEVS = (VRRP_DEV4, VRRP_DEV6)
SET = VPLS.format(bd(VNI)) + "/irb/anycast[name='gw']"


def dataplane(node):
    if node.name in GATEWAYS:
        gateway_dataplane(node)
    else:
        node_dataplane(node)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, dataplane, vrrpd=GATEWAYS, sharpd=("gw1",))


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    "The topology. Each test sets up its own state: one that failed skips no other."
    return get_topogen()


def configure(tgen, gw):
    sets = [vrrp_set({"priority": PRIORITY[gw]})]
    edit_ok(tgen.gears[gw], "merge", ROOT, gateway_services(gw, sets=sets))


def remove(node):
    edit_ok(node, "remove", SET)
    expect(lambda: None if vrrpd_router(node) is None else "vrrpd still has the set")


def check_up(node, devs=DEVS):
    for dev in devs:
        r = check_protodown(node, dev, False)
        if r:
            return r
    return None


@pytest.fixture
def pair():
    "Both gateways have the set, gw1 is master."
    tgen = _tgen()
    for gw in GATEWAYS:
        configure(tgen, gw)
    expect(check_master, tgen, "gw1", count=60)
    return tgen, tgen.gears["gw1"], tgen.gears["gw2"]


def test_evpn_convergence():
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


@pytest.mark.parametrize("vrrpd", ["runs", "stopped"])
def test_device_is_up_after_the_set(pair, vrrpd):
    """The set goes from the backup: its devices are up and stay so, nobody
    asks for their protodown any more. A set that no vrrpd serves holds them,
    and lets them go as well."""
    tgen, _, gw2 = pair
    remove(gw2)
    expect(check_up, gw2)
    holds(lambda: check_up(gw2), seconds=3)
    if vrrpd == "stopped":
        kill_router_daemons(tgen, "gw2", ["vrrpd"], save_config=False)
    try:
        configure(tgen, "gw2")
        expect(check_held, gw2)
        edit_ok(gw2, "remove", SET)
        expect(check_up, gw2)
        holds(lambda: check_up(gw2), seconds=6)
    finally:
        if vrrpd == "stopped":
            start_router_daemons(tgen, "gw2", ["vrrpd"])


def test_device_is_up_after_another_client(pair):
    """The set is gone from gw1. sharpd asks for protodown of its device and
    withdraws it: the device is up as before."""
    _, gw1, _ = pair
    remove(gw1)
    expect(check_up, gw1)

    def sharps(down):
        kernel, zebra, reason = protodown(gw1, VRRP_DEV4)
        if (kernel, zebra == "on", "sharp" in (reason or "")) == (down, down, down):
            return None
        return "gw1: kernel %s, zebra %s %s" % (kernel, zebra, reason)

    gw1.vtysh_cmd("sharp interface %s protodown" % VRRP_DEV4)
    expect(sharps, True)
    gw1.vtysh_cmd("no sharp interface %s protodown" % VRRP_DEV4)
    expect(sharps, False)
    holds(lambda: sharps(False), seconds=3)


def make_dev4(node):
    add_macvlan(node, VRRP_DEV4, SVI, VRRP_MAC4, mode=VRRP_MODE)
    addr(node, VRRP_DEV4, vip(VNI) + "/32")


def test_new_device_has_no_old_reason(pair):
    """The held IPv4 device of the backup is deleted, then the set. A new
    device of the name is up. The set again: the new one is held."""
    tgen, _, gw2 = pair
    expect(check_held, gw2)
    gw2.cmd_raises("ip link del dev %s" % VRRP_DEV4)
    try:
        remove(gw2)
    finally:
        make_dev4(gw2)
    expect(check_up, gw2)
    holds(lambda: check_up(gw2), seconds=3)
    configure(tgen, "gw2")
    expect(check_master, tgen, "gw1", count=60)
    expect(check_held, gw2)


def test_reason_taken_off_a_backup(pair):
    """Another program takes FRR's reason and the flag off both devices of the
    backup, once: they are held again and the roles stay."""
    tgen, _, gw2 = pair
    for dev in DEVS:
        gw2.cmd_raises("ip link set dev %s protodown_reason 7 off protodown off" % dev)
    expect(check_held, gw2, count=10)
    assert check_role(gw2, "backup") is None
    expect(check_master, tgen, "gw1")


def test_backup_is_held_while_its_vrrpd_hangs(pair):
    """zebra starts anew while the backup's vrrpd does not run on: nobody
    reports a state for the devices, and they stay down."""
    tgen, _, gw2 = pair
    vrrpd = dict(gw2.net.listDaemons())["vrrpd"]
    vrrpd.signal(signal.SIGSTOP)
    try:
        kill_router_daemons(tgen, "gw2", ["zebra"], save_config=False)
        # the file goes to every daemon, and vrrpd takes nothing now
        error = gw2.net.startRouterDaemons(["zebra"], replay_config=False)
        assert not error, error
        expect(check_held, gw2)
        # longer than two master down intervals
        holds(lambda: check_held(gw2), seconds=10)
    finally:
        vrrpd.signal(signal.SIGCONT)
    # it can be master for a moment, it has heard nobody for so long
    expect(check_master, tgen, "gw1", count=60)
    expect(check_held, gw2)


def test_svi_leaves_the_vrf_and_comes_back(pair):
    """The backup's SVI and the set's macvlans leave the tenant's VRF, and
    come back with the addresses the kernel took off them: gw1 is master
    throughout, gw2 is backup with its devices held."""
    tgen, gw1, gw2 = pair
    vrf = "t10"
    devs = (SVI,) + DEVS
    try:
        for dev in devs:
            gw2.cmd_raises("ip link set %s nomaster" % dev)
        expect(check_role, gw1, "master")
    finally:
        for dev in devs:
            gw2.cmd_raises("ip link set %s master %s" % (dev, vrf))
        for dev, ip in (
            (SVI, unique_ip6("gw2", VNI) + "/64"),
            (VRRP_DEV6, VLL + "/64"),
            (VRRP_DEV6, vip6(VNI) + "/128"),
        ):
            gw2.cmd("ip addr replace %s dev %s nodad" % (ip, dev))
    assert unique_ip("gw2", VNI) in gw2.cmd("ip -4 addr show dev %s" % SVI)
    expect(check_master, tgen, "gw1", count=60)
    expect(check_held, gw2)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
