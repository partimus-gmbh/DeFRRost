#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Hosts of two subnets behind two leaves reach each other through the
anycast gateways and the L3VNI (symmetric IRB, RFC 9135 4.2): the leaf of
the sender routes into the IP-VRF and over VXLAN with the L3VNI to the
leaf of the receiver, which routes into the receiver's subnet. The port of
the old bgp_evpn_anycast_macvlan suite (VyOS) to the fork's IRB sets.

Standard layout of irb_edge_common.py on both leaves, VNI 100 in mode 2
(vlan100 unique, anycast set on macvlan gw100), VNI 200 in mode 1 (anycast
on vlan200), both in VRF t10. t10 is an EVPN VRF with L3VNI 4000 on VLAN
4000 of vxlan0, its SVI vlan4000 carries the leaf's own MAC (the Router's
MAC). ARP suppression is on. h1 sits behind leaf1 in VLAN 100, h2 behind
leaf2 in VLAN 200.

Both leaves have both subnets, so traffic could also go asymmetrically,
bridged in the receiver's VNI. The host routes (/32) in t10 decide: they
point at the other leaf over vlan4000, and the captures on the underlay
show in which VNI the packets travel.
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
    check_std,
    check_vteps,
    edit_ok,
    expect,
    host_ports,
    ping,
    start,
    std_dataplane,
    std_services,
    vip,
    ip_vrf,
)
from irb_symmetric_common import (
    L3VNI,
    PEER,
    VxlanCapture,
    check_host_route,
    check_l3vni,
    check_local_host,
    check_vnis,
    host_of,
    l3vni_dataplane,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]


def dataplane(leaf):
    std_dataplane(leaf)
    l3vni_dataplane(leaf)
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


#
# tests
#


def test_evpn_convergence():
    """Both leaves see each other as remote VTEP on both L2VNIs, and t10 is
    an EVPN VRF with L3VNI 4000 on both."""
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)
    for leaf in LEAVES:
        node = tgen.gears[leaf]
        ip_vrf(node, L3VNI)
    for leaf in LEAVES:
        expect(check_l3vni, tgen.gears[leaf], count=60)


def test_config():
    "Both leaves take the standard IRB configuration and send its routes."
    tgen = _tgen()
    for leaf in LEAVES:
        edit_ok(tgen.gears[leaf], "merge", ROOT, std_services(leaf))
    for leaf in LEAVES:
        expect(check_std, tgen, leaf, only_irb=True)


def test_host_routes():
    """Each host is a local entry on its leaf, and the other leaf has it
    as a /32 in t10 over the L3VNI and as a remote entry of its VNI."""
    tgen = _tgen()
    for leaf in LEAVES:
        host = tgen.gears[host_of(leaf)]
        host.run("ip neigh flush dev %s-eth0" % host.name)
        expect(ping, host, vip(HOSTS[host.name]["vni"]))
        expect(check_local_host, tgen.gears[leaf], host)
    for leaf in LEAVES:
        expect(check_host_route, tgen.gears[leaf], tgen.gears[host_of(PEER[leaf])])


def test_routed_symmetric():
    """h1 and h2 ping each other. Each request and each reply crosses the
    fabric in the L3VNI, none in an L2VNI: the sender's leaf routed it
    into t10, the receiver's leaf out of it."""
    tgen = _tgen()
    h1, h2 = tgen.gears["h1"], tgen.gears["h2"]
    ip1, ip2 = HOSTS["h1"]["ip"], HOSTS["h2"]["ip"]
    expect(ping, h1, ip2)
    caps = {leaf: VxlanCapture(tgen.gears[leaf]) for leaf in LEAVES}
    for _ in range(3):
        assert ping(h1, ip2) is None, "h1 lost a ping to h2"
        assert ping(h2, ip1) is None, "h2 lost a ping to h1"
    seen = {leaf: cap.stop() for leaf, cap in caps.items()}
    # what leaf2 receives from leaf1 and leaf1 from leaf2
    for src, dst, leaf in ((ip1, ip2, "leaf2"), (ip2, ip1, "leaf1")):
        check_vnis(seen[leaf], src, dst, 8, L3VNI)
        check_vnis(seen[leaf], dst, src, 0, L3VNI)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
