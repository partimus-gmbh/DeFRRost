#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The SVI of an L3VNI becomes another interface: the tenants that import the
routes of its tenant follow it, not that tenant alone.

    pe1 --+-- s1 (10.0.0.0/24)
    pe2 --+

pe2 has 10.100.2.0/24 and 2001:db8:2::/64 in red (L3VNI 4001). At pe1 three
tenants have them:

  red     both by the L3VNI, on red's SVI
  blue    both from red with evpn-route-next-hop direct, on red's SVI: the IPv4
          one by the name of red, the IPv6 one from the VPN by route target
  green   the IPv4 one from red by name with evpn-route-next-hop
          source-instance, through red's VRF device

blue has a LAN and the L3VNI 4002. red of pe2 imports blue the same way, so a
frame from blue of pe1 to red of pe2 and its answer each take an imported route.

red's SVI at pe1 is first the bridge br4001 itself, which filters no VLANs, and
then the VLAN device svi-red on it.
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
from bgp_evpn_leaf_failures.leaf_lib import kernel, poll, run_all, vtep_of

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

VTEP = {"pe1": "10.0.0.1", "pe2": "10.0.0.2"}
TABLES = {"red": 1001, "blue": 1002, "green": 1003}
TENANTS = {"pe1": tuple(TABLES), "pe2": ("red", "blue")}
L3VNIS = {4001: "red", 4002: "blue"}
LAN = {"pe1": "blue", "pe2": "red"}
PREFIXES = ("10.100.2.0/24", "2001:db8:2::/64")
# what blue of pe1 reaches at pe2, from where
REMOTE = {"10.100.2.1": "10.100.1.1", "2001:db8:2::1": "2001:db8:1::1"}
FRAMES = 5


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    for name in VTEP:
        tgen.add_router(name)
        switch.add_link(tgen.gears[name], "%s-eth0" % name)


def linux(node):
    run_all(
        node,
        "sysctl -w net.ipv4.ip_forward=1\nsysctl -w net.ipv6.conf.all.forwarding=1",
    )
    for tenant in TENANTS[node.name]:
        run_all(
            node,
            """
            ip link add {0} type vrf table {1}
            ip link set {0} up
            """.format(
                tenant, TABLES[tenant]
            ),
        )
    for vni, tenant in L3VNIS.items():
        run_all(
            node,
            """
            ip link add br{0} address 00:00:5e:00:{1}:0{2} type bridge
            ip link set br{0} master {3} addrgenmode none
            ip link add vxlan{0} type vxlan id {0} dstport 4789 local {4} nolearning
            ip link set vxlan{0} master br{0} addrgenmode none
            bridge link set dev vxlan{0} learning off
            ip link set br{0} up
            ip link set vxlan{0} up
            """.format(
                vni, vni % 100, VTEP[node.name][-1], tenant, VTEP[node.name]
            ),
        )
    run_all(
        node,
        """
        ip link add lan type dummy
        ip link set lan master {0}
        ip link set lan up
        """.format(
            LAN[node.name]
        ),
    )


def setup_module(mod):
    if not topotest.platform_has_vrf() or not topotest.platform_has_evpn():
        pytest.skip("platform does not support VRF or EVPN")
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name in VTEP:
        linux(tgen.gears[name])
        tgen.gears[name].load_frr_config(os.path.join(CWD, name, "frr.conf"))
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


@pytest.fixture(name="pe1")
def fixture_pe1():
    return get_topogen().gears["pe1"]


def ways(pe1, tenant):
    "The next hop and the device of each prefix in the kernel's table of tenant."
    found = {}
    for prefix in PREFIXES:
        flag = "-6" if ":" in prefix else "-4"
        rows = kernel(pe1, "ip %s -j route show vrf %s %s" % (flag, tenant, prefix))
        hops = [hop for row in rows for hop in row.get("nexthops", [row])]
        found[prefix] = [(vtep_of(hop.get("gateway")), hop.get("dev")) for hop in hops]
    return found


def by_svi(device):
    return {prefix: [(VTEP["pe2"], device)] for prefix in PREFIXES}


def lost(pe1):
    "The addresses of red at pe2 that do not answer each frame from blue."
    without = []
    for address, source in REMOTE.items():
        out = pe1.cmd(
            "ip vrf exec blue ping -c %d -i 0.1 -W 1 -I %s %s"
            % (FRAMES, source, address)
        )
        if ", %d received" % FRAMES not in out:
            without.append(address)
    return without


def svi_index(pe1):
    rows = kernel(pe1, "ip -j link show dev svi-red")
    return rows[0]["ifindex"] if rows else None


def new_svi(pe1):
    "svi-red as another interface of the same name."
    before = svi_index(pe1)
    # in one go: the new one is there when the old one has just gone
    pe1.cmd_raises(
        "ip link del svi-red && ip link add svi-red index %d link br4001"
        " type vlan id 1 && ip link set svi-red master red addrgenmode none"
        " && ip link set svi-red up" % (before + 1000)
    )
    assert svi_index(pe1) != before, "svi-red has the index it had"


def check_source(pe1, device, what):
    "The tenant of the L3VNI and the importer that names nothing of the SVI."
    poll(lambda: ways(pe1, "red"), by_svi(device), "%s: red" % what)
    through_red = {PREFIXES[0]: [(None, "red")], PREFIXES[1]: []}
    poll(lambda: ways(pe1, "green"), through_red, "%s: green" % what)


def check_importer(pe1, device, what):
    poll(lambda: ways(pe1, "blue"), by_svi(device), "%s: blue" % what)
    poll(lambda: lost(pe1), [], "%s: frames lost from blue to red" % what)


def test_the_bridge_is_the_svi(pe1):
    check_source(pe1, "br4001", "start")
    check_importer(pe1, "br4001", "start")


def test_the_source_moves_to_a_vlan_device(pe1):
    run_all(
        pe1,
        """
        ip link set br4001 type bridge vlan_filtering 1
        bridge vlan add vid 1 dev br4001 self
        ip link add link br4001 name svi-red type vlan id 1
        ip link set svi-red master red addrgenmode none
        ip link set svi-red up
        """,
    )
    check_source(pe1, "svi-red", "a VLAN device is the SVI")


def test_the_importer_moves_to_a_vlan_device(pe1):
    check_importer(pe1, "svi-red", "a VLAN device is the SVI")


def test_the_bridge_leaves_the_tenant(pe1):
    pe1.cmd_raises("ip link set br4001 nomaster")
    check_source(pe1, "svi-red", "the bridge left red")
    check_importer(pe1, "svi-red", "the bridge left red")


def test_another_svi_at_once(pe1):
    new_svi(pe1)
    check_source(pe1, "svi-red", "another SVI")
    check_importer(pe1, "svi-red", "another SVI")


def zebra_restarts(pe1, between):
    kill_router_daemons(pe1.tgen, "pe1", ["zebra"], save_config=False)
    between()
    start_router_daemons(pe1.tgen, "pe1", ["zebra"])


def test_zebra_restarts_with_the_svi(pe1):
    zebra_restarts(pe1, lambda: None)
    check_source(pe1, "svi-red", "zebra is back")
    check_importer(pe1, "svi-red", "zebra is back")


def test_the_source_has_another_svi_behind_a_restart_of_zebra(pe1):
    zebra_restarts(pe1, lambda: new_svi(pe1))
    check_source(pe1, "svi-red", "zebra is back to another SVI")


def test_the_importer_has_another_svi_behind_a_restart_of_zebra(pe1):
    check_importer(pe1, "svi-red", "zebra is back to another SVI")


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
