#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A device under an L3VNI goes down and up while bgpd is away for a graceful
restart: the kernel drops the tenant's routes with the link, and nobody but
zebra can write them again.

    pe1 --+-- s1 (10.0.0.0/24)
    pe2 --+

Both forms of device: the tenant red has its L3VNI on the single VXLAN device
svd1 with an SVI on the bridge br1, the tenant blue has the device vxlan600
alone in the bridge br600, which is the SVI.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

NUMBER = {"pe1": 1, "pe2": 2}
TABLES = {"red": 1001, "blue": 1002}
# the VXLAN device of each tenant and its SVI
DEVICES = {"red": ("svd1", "svi-red"), "blue": ("vxlan600", "br600")}
# what pe1 reaches at pe2 in each tenant, from where
REMOTE = {"10.100.2.1": "10.100.1.1", "2001:db8:2::1": "2001:db8:1::1"}
FRAMES = 5
SOON = 10


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    for name in NUMBER:
        tgen.add_router(name)
        switch.add_link(tgen.gears[name], "%s-eth0" % name)


def _linux(node):
    number = NUMBER[node.name]
    vtep = "10.0.0.%d" % number
    lines = [
        "sysctl -w net.ipv4.ip_forward=1",
        "sysctl -w net.ipv6.conf.all.forwarding=1",
    ]
    for tenant, table in TABLES.items():
        lines += [
            "ip link add %s type vrf table %d" % (tenant, table),
            "ip link set %s up" % tenant,
            "ip link add lan-%s type dummy" % tenant,
            "ip link set lan-%s master %s" % (tenant, tenant),
            "ip link set lan-%s up" % tenant,
        ]
    lines += [
        "ip link add br1 address 00:00:5e:00:53:1%d type bridge stp_state 0"
        " vlan_filtering 1" % number,
        "ip link set br1 addrgenmode none",
        "ip link set br1 up",
        "ip link add svd1 type vxlan dstport 4789 local %s nolearning external" % vtep,
        "ip link set svd1 master br1 addrgenmode none",
        "bridge link set dev svd1 vlan_tunnel on learning off",
        "bridge vlan add vid 50 dev svd1",
        "bridge vlan add vid 50 dev svd1 tunnel_info id 500",
        "bridge vlan add vid 50 dev br1 self",
        "ip link add link br1 name svi-red type vlan id 50",
        "ip link set svi-red master red addrgenmode none",
        "ip link set svi-red up",
        "ip link set svd1 up",
        "ip link add br600 address 00:00:5e:00:53:2%d type bridge stp_state 0" % number,
        "ip link set br600 master blue addrgenmode none",
        "ip link add vxlan600 type vxlan id 600 dstport 4790 local %s nolearning"
        % vtep,
        "ip link set vxlan600 master br600 addrgenmode none",
        "bridge link set dev vxlan600 learning off",
        "ip link set vxlan600 up",
        "ip link set br600 up",
    ]
    node.cmd_raises(" && ".join(lines))


def setup_module(mod):
    if not topotest.platform_has_vrf() or not topotest.platform_has_evpn():
        pytest.skip("platform does not support VRF or EVPN")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name in NUMBER:
        _linux(tgen.gears[name])
        tgen.gears[name].load_frr_config(os.path.join(CWD, name, "frr.conf"))
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def _lost(tenants=tuple(TABLES)):
    "The frames that do not come back from pe2 in each tenant, by address"
    pe1 = get_topogen().gears["pe1"]
    lost = {}
    for tenant in tenants:
        for address, source in REMOTE.items():
            out = pe1.cmd(
                "ip vrf exec %s ping -c %d -i 0.1 -W 1 -I %s %s"
                % (tenant, FRAMES, source, address)
            )
            if ", %d received" % FRAMES not in out:
                lost["%s %s" % (tenant, address)] = [
                    line for line in out.splitlines() if "received" in line
                ]
    return lost


def _nothing_lost(what):
    _, lost = topotest.run_and_expect(_lost, {}, count=60, wait=1)
    assert lost == {}, "%s: frames were lost: %s" % (what, lost)


def test_tenants_forward():
    _nothing_lost("start")


def test_tenants_forward_without_bgpd():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    kill_router_daemons(tgen, "pe1", ["bgpd"])
    lost = _lost()
    assert lost == {}, "bgpd is away: frames were lost: %s" % lost


@pytest.mark.parametrize("part", (0, 1), ids=("vxlan-device", "svi"))
@pytest.mark.parametrize("tenant", TABLES)
def test_device_goes_down_and_up_without_bgpd(tenant, part):
    pe1 = get_topogen().gears["pe1"]
    device = DEVICES[tenant][part]
    other = [name for name in TABLES if name != tenant]
    pe1.cmd_raises("ip link set %s down" % device)
    lost = _lost(other)
    assert lost == {}, "%s is down, the other tenant: %s" % (device, lost)
    pe1.cmd_raises("ip link set %s up" % device)
    topotest.expect_within(_lost, {}, SOON, "frames lost, %s was down" % device)


def test_bgpd_comes_back():
    start_router_daemons(get_topogen(), "pe1", ["bgpd"])
    _nothing_lost("bgpd is back")


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
