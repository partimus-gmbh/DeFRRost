#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Mode 2 IRB (unique-on-interface svi) with real hosts. Both bridge domains are mode
2 on both leaves: the SVI carries the leaf's unique MAC and address, the
anycast gateway lives on a macvlan gw<vni> with 00:00:5e:00:01:01. The
leaves route asymmetrically and resolve hosts from their unique address.

The dataplane follows the prerequisites for a gateway on a macvlan:
arp_ignore 1 on SVIs and macvlans (each device answers only for its own
addresses), local FDB entries for the gateway and unique MACs, and ARP
suppression on the VXLAN port, so a request for a local address never
leaves the leaf.

h1 sits behind leaf1 in VLAN 100, h2 behind leaf2 in VLAN 200.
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

from irb_edge_common import (
    HOSTS,
    LEAVES,
    ROOT,
    VMAC4,
    base_dataplane,
    check_kernel_neigh,
    check_type2,
    check_vteps,
    edit_ok,
    expect,
    host_ports,
    irb_mode2,
    mode2_devices,
    ping,
    services,
    start,
    unique_ip,
    unique_mac,
    vip,
    vpls,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    ),
]


def dataplane(leaf):
    base_dataplane(leaf)
    mode2_devices(leaf, 100)
    mode2_devices(leaf, 200)
    leaf.cmd_raises("bridge link set dev vxlan0 neigh_suppress on")
    host_ports(leaf)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, dataplane)


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def test_evpn_convergence():
    "Both leaves see each other as remote VTEP on both VNIs."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


def test_config():
    "Both leaves advertise their unique and the anycast route of both VNIs."
    tgen = _tgen()
    spine = tgen.gears["spine"]
    for name in LEAVES:
        edit_ok(
            tgen.gears[name],
            "merge",
            ROOT,
            services(vpls(100, irb_mode2(name, 100)), vpls(200, irb_mode2(name, 200))),
        )
    for name in LEAVES:
        for vni in (100, 200):
            expect(
                check_type2,
                spine,
                tgen.gears[name],
                vni,
                [(unique_mac(name, vni), unique_ip(name, vni)), (VMAC4, vip(vni))],
            )


def test_gateway_arp_answered_locally():
    """h1 resolves its gateway to the shared MAC, answered by leaf1: leaf2's
    gateway macvlan never sees the request, so it never learns h1 from it,
    and neither SVI answers with its unique MAC."""
    tgen = _tgen()
    h1, leaf2 = tgen.gears["h1"], tgen.gears["leaf2"]
    h1.run("ip neigh flush all")
    expect(ping, h1, vip(100))
    expect(check_kernel_neigh, h1, "h1-eth0", vip(100), VMAC4)
    # several more round trips after the first resolution
    for _ in range(3):
        assert ping(h1, vip(100)) is None
    assert check_kernel_neigh(leaf2, "gw100", HOSTS["h1"]["ip"], present=False) is None
    assert check_kernel_neigh(h1, "h1-eth0", vip(100), VMAC4) is None


def test_routed_traffic():
    "h1 and h2 reach each other through the anycast gateways."
    tgen = _tgen()
    h1, h2 = tgen.gears["h1"], tgen.gears["h2"]
    expect(ping, h1, HOSTS["h2"]["ip"], count=30)
    expect(ping, h2, HOSTS["h1"]["ip"])
    expect(check_kernel_neigh, h2, "h2-eth0", vip(200), VMAC4)


def test_gateway_follows_local_leaf():
    """leaf1's gateway macvlan going down withdraws leaf1's gateway route,
    up brings it back, and h1 then resolves the gateway to the shared MAC
    again."""
    tgen = _tgen()
    leaf1, spine, h1 = tgen.gears["leaf1"], tgen.gears["spine"], tgen.gears["h1"]
    leaf1.cmd_raises("ip link set gw100 down")
    expect(check_type2, spine, leaf1, 100, absent=[(VMAC4, vip(100))])
    leaf1.cmd_raises("ip link set gw100 up")
    expect(check_type2, spine, leaf1, 100, [(VMAC4, vip(100))])
    h1.run("ip neigh flush all")
    expect(ping, h1, vip(100))
    expect(check_kernel_neigh, h1, "h1-eth0", vip(100), VMAC4)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
