#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A gateway device takes the MAC of a host.

The topology, the hosts and the configuration are those of bgp_evpn_irb_mh in
its second mode. No host has the MAC of a gateway: whichever of the three kinds
of row leaf1 has for the host, no row on the SVI leads to that MAC any more.
With another MAC on the gateway the host has its rows again.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../bgp_evpn_irb_mh"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.topogen import get_topogen

from irb_mh_common import (
    HM_MAC,
    HOSTS,
    case_config,
    case_convergence,
    expect,
    mode2_dataplane,
    ping,
    start,
    vip,
    vip6,
)
from irb_edge_common import (
    VMAC4,
    VPLS,
    bd,
    edit_ok,
    host_mac,
    set_leaf,
    zebra_mac,
)
from neigh_rows_common import check_rows, rows
from neigh_rows_segment import (
    SYNCHRONIZED,
    VNI,
    everybody_speaks,
    hosts_rows,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

SET_MAC = "irb/anycast[name=gw]/mac"


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, mode2_dataplane)


def teardown_module(_mod):
    get_topogen().stop_topology()


def test_convergence():
    tgen = get_topogen()
    case_convergence(tgen)
    case_config(tgen, 2, 0)
    everybody_speaks(tgen)


def check_gateway_has(leaf, vni, mac):
    "zebra has mac as the one of a gateway set."
    found = zebra_mac(leaf, vni, mac) or {}
    if found.get("type") == "local" and found.get("irb"):
        return None
    return "%s vni %d %s: %s, expected a gateway's" % (leaf.name, vni, mac, found)


def check_no_row_with(leaf, dev, mac):
    found = {ip: r for ip, r in rows(leaf, dev).items() if r["mac"] == mac}
    return "%s %s: %s" % (leaf.name, dev, found) if found else None


@pytest.mark.parametrize("host", ["h1", "h2", "hm"])
def test_gateway_takes_the_mac_of_a_host(host):
    """leaf1 has the kernel's row for h1, a remote one for h2 and a
    synchronized one for hm. Its gateway set and the set's device get the MAC
    of the host."""
    tgen = get_topogen()
    leaf1 = tgen.gears["leaf1"]
    everybody_speaks(tgen)
    vni, mac, want = VNI, HM_MAC, SYNCHRONIZED
    if host == "h1":
        vni, mac = HOSTS[host]["vni"], host_mac(tgen.gears[host])
        for gw in (vip(vni), vip6(vni)):
            expect(ping, tgen.gears[host], gw)
        want = {HOSTS[host][f]: ("the kernel's", mac) for f in ("ip", "ip6")}
    elif host == "h2":
        mac, want = host_mac(tgen.gears[host]), hosts_rows(tgen, host)
    dev, svi = "gw%d" % vni, "vlan%d" % vni
    expect(check_rows, leaf1, want, svi)

    set_leaf(leaf1, vni, SET_MAC, mac)
    leaf1.cmd_raises("ip link set %s address %s" % (dev, mac))
    try:
        expect(check_gateway_has, leaf1, vni, mac)
        expect(check_no_row_with, leaf1, svi, mac, count=20)
    finally:
        edit_ok(leaf1, "remove", VPLS.format(bd(vni)) + "/irb/anycast[name='gw']/mac")
        leaf1.cmd_raises("ip link set %s address %s" % (dev, VMAC4))
    expect(check_gateway_has, leaf1, vni, VMAC4)
    if host == "h1":
        for gw in (vip(vni), vip6(vni)):
            expect(ping, tgen.gears[host], gw)
    else:
        everybody_speaks(tgen)
    expect(check_rows, leaf1, want, svi)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
