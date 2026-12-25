#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The MACs of a bridge that begins and ends to filter by VLAN.

While leaf2's bridge filters, an SVI is part of the bridge domain of its VLAN.
While it does not, the bridge is one bridge domain, and each VLAN device on it
is part of that.

leaf2 has bridge domain 300 on a VXLAN device of its own, which has a VNI also
where the bridge does not filter.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413,W0611
from owned_macs_common import (
    LEAF_LO,
    ROOT,
    access_port,
    add_svi,
    check_link,
    check_ready,
    check_remote_mac,
    edit_ok,
    expect,
    fdb_is_remote,
    fdb_rows,
    holds,
    inject,
    refused,
    check_refused_more,
    route,
    running,
    services,
    setup_module,
    stop_injector,
    teardown_module,
    vpls,
)

VNI = 300
VXLAN = "vxlan300"


def filtering(leaf, on):
    "leaf's bridge filters by VLAN or not, in the kernel and in zebra."
    leaf.cmd_raises("ip link set bridge type bridge vlan_filtering %d" % on)

    def seen():
        out = leaf.vtysh_cmd("show interface bridge json", isjson=True)
        have = out.get("bridge", {}).get("bridgeVlanAware")
        return None if have == bool(on) else "bridgeVlanAware is %s" % have

    expect(seen)


def rows(leaf, mac):
    "The rows of a peer's MAC on the VXLAN device, the bridge's and its own."
    return [r for r in fdb_rows(leaf, mac) if r["ifname"] == VXLAN and fdb_is_remote(r)]


def check_in(leaf, mac):
    if not rows(leaf, mac):
        return "%s: no row of %s on %s" % (leaf.name, mac, VXLAN)
    return check_remote_mac(leaf, VNI, mac, True)


def check_out(leaf, mac):
    if rows(leaf, mac):
        return "%s: %s has rows %s" % (leaf.name, mac, rows(leaf, mac))
    return check_remote_mac(leaf, VNI, mac, False)


def test_evpn_convergence():
    tgen = running()
    leaf2 = tgen.gears["leaf2"]
    expect(check_ready, tgen)
    # the external device has the VXLAN port
    leaf2.cmd_raises(
        "ip link add %s type vxlan id %d dstport 4790 local %s nolearning"
        % (VXLAN, VNI, LEAF_LO["leaf2"])
    )
    leaf2.cmd_raises("ip link set %s addrgenmode none" % VXLAN)
    access_port(leaf2, VXLAN, VNI)
    leaf2.cmd_raises("bridge link set dev %s learning off" % VXLAN)
    leaf2.cmd_raises("bridge vlan add vid %d dev bridge self" % VNI)
    edit_ok(leaf2, "merge", ROOT, services(vpls(VNI)))
    mac = "02:aa:00:00:03:00"
    try:
        inject(tgen, [route(mac, vni=VNI, static=False)])
        expect(check_in, leaf2, mac)
        for on in (0, 1):
            filtering(leaf2, on)
            expect(check_in, leaf2, mac)
    finally:
        stop_injector()


def test_bridge_filtering_switched():
    """The SVI of bridge domain 300 has the MAC of a peer's host: the route is
    refused while the bridge filters, while it does not, and again after."""
    tgen = running()
    leaf2 = tgen.gears["leaf2"]
    mac = "02:aa:00:00:03:01"
    before = refused(leaf2, VNI)
    try:
        add_svi(leaf2, VNI, mac)
        expect(check_link, leaf2, "vlan300", mac)
        inject(tgen, [route(mac, vni=VNI, static=False)])
        expect(check_refused_more, leaf2, VNI, before)
        expect(check_out, leaf2, mac)
        for on in (0, 1):
            filtering(leaf2, on)
            holds(check_out, leaf2, mac, seconds=3)
    finally:
        filtering(leaf2, 1)
        stop_injector()
        leaf2.run("ip link del vlan300")


def test_svi_of_another_vlan():
    """An SVI of VLAN 301 has the MAC of a peer's host in bridge domain 300.
    While the bridge filters the route is installed. While it does not, the SVI
    is part of the one bridge domain there is, and the route is refused."""
    tgen = running()
    leaf2 = tgen.gears["leaf2"]
    mac = "02:aa:00:00:03:02"
    try:
        leaf2.cmd_raises("bridge vlan add vid 301 dev bridge self")
        add_svi(leaf2, 301, mac)
        expect(check_link, leaf2, "vlan301", mac)
        inject(tgen, [route(mac, vni=VNI, static=False)])
        expect(check_in, leaf2, mac, count=10)
        before = refused(leaf2, VNI)
        filtering(leaf2, 0)
        expect(check_refused_more, leaf2, VNI, before)
        expect(check_out, leaf2, mac)
        filtering(leaf2, 1)
        expect(check_in, leaf2, mac)
    finally:
        filtering(leaf2, 1)
        stop_injector()
        leaf2.run("ip link del vlan301")
