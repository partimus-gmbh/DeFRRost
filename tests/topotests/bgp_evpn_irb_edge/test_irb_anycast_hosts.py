#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Anycast-only IRB (anycast set on the SVI, unsolicited-neighbor-learning enable)
with real hosts. Both bridge domains are mode 1 on both leaves: the SVI
carries the shared MAC and the gateway address, the leaves route
asymmetrically.

h1 sits behind leaf1 in VLAN 100, h2 behind leaf2 in VLAN 200. When h1
pings h2, leaf1 routes into VLAN 200 and resolves h2 with the shared MAC as
source. h2 answers to that MAC, and the answer is delivered at leaf2, which
owns the same MAC. leaf2 never asked, so only unsolicited neighbor learning
lets it learn h2, advertise it and so let leaf1 forward. The way back works
the same with the roles of the leaves swapped.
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
    LEAF_LO,
    LEAVES,
    ROOT,
    any_mac,
    base_dataplane,
    check_kernel_neigh,
    check_type2,
    check_vteps,
    edit_ok,
    expect,
    host_mac,
    host_ports,
    irb_mode1,
    mode1_devices,
    ping,
    services,
    start,
    vip,
    vpls,
    zebra_neigh,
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
    mode1_devices(leaf, 100)
    mode1_devices(leaf, 200)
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
    """Both leaves take the anycast-only configuration, advertise the shared
    MAC/IP of both bridge domains, and zebra turned on unsolicited neighbor
    learning on both SVIs."""
    tgen = _tgen()
    spine = tgen.gears["spine"]
    for name in LEAVES:
        edit_ok(
            tgen.gears[name],
            "merge",
            ROOT,
            services(vpls(100, irb_mode1(100)), vpls(200, irb_mode1(200))),
        )
    for name in LEAVES:
        leaf = tgen.gears[name]
        for vni in (100, 200):
            expect(check_type2, spine, leaf, vni, [(any_mac(vni), vip(vni))])
            knob = "/proc/sys/net/ipv4/conf/vlan%d/arp_accept" % vni
            assert leaf.cmd_raises("cat %s" % knob).strip() == "2"


def test_remote_host_resolution():
    """h1 pings h2 across both leaves before any of them knows a host.
    leaf2 learns h2 from the answer to leaf1's request (h2 takes its
    gateway's MAC from that request and never asks itself), leaf1 knows h1
    from h1's gateway request. Both are advertised as ordinary (not
    static) MAC/IP routes, and each leaf installs the other's host as a
    remote neighbor."""
    tgen = _tgen()
    spine = tgen.gears["spine"]
    h1, h2 = tgen.gears["h1"], tgen.gears["h2"]
    for name in LEAVES:
        for vni in (100, 200):
            tgen.gears[name].run("ip neigh flush dev vlan%d" % vni)
    for h in (h1, h2):
        h.run("ip neigh flush all")

    expect(ping, h1, HOSTS["h2"]["ip"], count=30)

    for host, origin, peer, vni in (
        ("h2", "leaf2", "leaf1", 200),
        ("h1", "leaf1", "leaf2", 100),
    ):
        ip, mac = HOSTS[host]["ip"], host_mac(tgen.gears[host])
        origin_leaf, peer_leaf = tgen.gears[origin], tgen.gears[peer]
        expect(check_kernel_neigh, origin_leaf, "vlan%d" % vni, ip, mac)
        expect(
            check_type2,
            spine,
            origin_leaf,
            vni,
            [(mac, ip)],
            static=False,
            must_not=("sticky MAC",),
        )
        n = zebra_neigh(peer_leaf, vni, ip)
        assert (
            n and n.get("type") == "remote" and n.get("remoteVtep") == LEAF_LO[origin]
        ), "%s on %s: %s" % (ip, peer, n)
        expect(check_kernel_neigh, peer_leaf, "vlan%d" % vni, ip, mac)

    expect(ping, h2, HOSTS["h1"]["ip"])


def test_hosts_to_gateways():
    """Each host reaches both gateway addresses at its own leaf and
    resolves its gateway to the shared MAC."""
    tgen = _tgen()
    for host in ("h1", "h2"):
        h = tgen.gears[host]
        own = HOSTS[host]["vni"]
        for vni in (100, 200):
            expect(ping, h, vip(vni))
        expect(check_kernel_neigh, h, "%s-eth0" % host, vip(own), any_mac(own))


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
