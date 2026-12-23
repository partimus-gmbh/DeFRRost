#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A VLAN-aware bridge with VNIs gets another name while it is down. For the
kernel it is the same device: its index, its ports, their VLANs and the
SVIs stay. zebra makes a new interface for the new name and ends the one of
the old name, which it frees unless it has a configuration.

What zebra holds for the bridge's VLANs (show evpn access-vlan) stays with
the device: it reads nothing of the interface that ended, the neighbors of
an SVI are found in the EVPN of its VLAN, and it goes with the VLAN and
with the bridge.

r1 alone runs a model bgpd: br0 with the VLANs 10 (VNI 100) and 30 (VNI
300) on vxlan0, the SVIs vlan10 and vlan30 in VRF RED, and the bond
hostbond1 (Ethernet segment 1) as a port with both VLANs. Each test starts
from new devices.
"""

import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import config, edits_ok, vrf_edits
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from evpn_mode_lib import (
    check_evpn_on,
    check_l2_vnis,
    expect,
    merge_default_bgp,
    services,
    strict_json,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
]

VNIS = {100: 10, 300: 30}
MODEL_BGP = {
    "frr-bgp:bgp": {
        "autonomous-system": 65000,
        "router-id": "10.0.0.1",
        "neighbor-defaults": {
            "address-family": {"ipv4-unicast": {"admin-state": "disable"}},
        },
    }
}


def check_backend(router):
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add RED type vrf table 10")
    r1.cmd_raises("ip link set RED up")
    r1.cmd_raises("ip link add hostbond1 type bond mode active-backup")
    r1.cmd_raises("ip link add host1 type dummy")
    r1.cmd_raises("ip link set host1 master hostbond1")
    r1.cmd_raises("ip link set host1 up")
    r1.cmd_raises("ip link set hostbond1 up")
    r1.load_frr_config(
        os.path.join(CWD, "zebra_es/r1/frr.conf"), extra_daemons=[("bgpd", "--model")]
    )
    tgen.start_router()
    expect(check_backend, r1)
    merge_default_bgp(r1, MODEL_BGP)
    edits_ok(r1, vrf_edits("merge", services((100, 300))))
    expect(check_evpn_on, r1, evpnMode="model", declaredDomain=True)
    yield tgen
    tgen.stop_topology()


def add_devices(router):
    "br0 with vxlan0, hostbond1 and the SVIs."
    router.cmd_raises("ip link add br0 type bridge stp_state 0 vlan_filtering 1")
    router.cmd_raises("ip link set br0 type bridge mcast_snooping 0")
    router.cmd_raises("ip link set br0 up")
    router.cmd_raises(
        "ip link add vxlan0 type vxlan dstport 4789 local 10.0.0.1 nolearning external"
    )
    router.cmd_raises("ip link set vxlan0 master br0 addrgenmode none")
    router.cmd_raises("bridge link set dev vxlan0 vlan_tunnel on")
    router.cmd_raises("bridge link set dev vxlan0 learning off")
    router.cmd_raises("bridge vlan del vid 1 dev vxlan0")
    router.cmd_raises("ip link set hostbond1 master br0")
    router.cmd_raises("bridge vlan del vid 1 dev hostbond1")
    for vni, vid in VNIS.items():
        router.cmd_raises("bridge vlan add vid %d dev vxlan0" % vid)
        router.cmd_raises(
            "bridge vlan add vid %d dev vxlan0 tunnel_info id %d" % (vid, vni)
        )
        router.cmd_raises("bridge vlan add vid %d dev hostbond1" % vid)
        router.cmd_raises("bridge vlan add vid %d dev br0 self" % vid)
        router.cmd_raises(
            "ip link add link br0 name vlan%d type vlan id %d" % (vid, vid)
        )
        router.cmd_raises("ip link set vlan%d master RED" % vid)
        router.cmd_raises("ip addr add 10.%d.0.1/24 dev vlan%d" % (vid, vid))
        router.cmd_raises("ip link set vlan%d up" % vid)
    router.cmd_raises("ip link set vxlan0 up")


def access_vlans(router):
    "What zebra holds per VLAN: {VLAN: (VXLAN device, VNI, ports)}."
    out = strict_json(router, "show evpn access-vlan json")
    if out is None:
        return None
    return {
        row["vlan"]: (row.get("vxlanIf"), row.get("vni"), row.get("memberIfCount"))
        for row in out
    }


def check_access_vlans(router, *vnis):
    "zebra holds the VLANs of vnis with their VNI and the port hostbond1, no others."
    want = {VNIS[vni]: ("vxlan0", vni, 1) for vni in vnis}
    got = access_vlans(router)
    return None if got == want else "access VLANs %s, not %s" % (got, want)


def check_es_evis(router):
    "Ethernet segment 1 is in both VNIs."
    for vni in VNIS:
        out = strict_json(router, "show evpn es-evi vni %d json" % vni)
        if not out or "local" not in out[0].get("type", []):
            return "VNI %d: %s" % (vni, out)
    return None


@pytest.fixture(params=["freed", "configured"])
def r1(tgen, request):
    """r1 with the devices, br0 without and with a configuration of its
    interface: zebra frees the interface at the rename or keeps it."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]
    if request.param == "configured":
        config(router, "configure terminal\ninterface br0\ndescription fabric\n")
    add_devices(router)
    expect(check_l2_vnis, router, sorted(VNIS))
    expect(check_access_vlans, router, *VNIS)
    expect(check_es_evis, router)
    yield router
    for device in ("vxlan0", "br0", "br0new"):
        router.run("ip link del %s" % device)
    if request.param == "configured":
        config(router, "configure terminal\nno interface br0\n")


def rename_down(router):
    "br0 down and br0new from now on, still down: zebra has the new name."
    router.cmd_raises("ip link set br0 down")
    router.cmd_raises("ip link set br0 name br0new")

    def check():
        out = strict_json(router, "show interface br0new json") or {}
        index = out.get("br0new", {}).get("index")
        return None if index and index > 0 else "br0new: %s" % out

    expect(check)


def check_running(tgen):
    assert not tgen.routers_have_failure(), tgen.errors


def test_show_after_the_rename(tgen, r1):
    "Each form of show evpn access-vlan answers, the VLANs are as before."
    rename_down(r1)
    r1.vtysh_cmd("show evpn access-vlan")
    check_running(tgen)
    r1.vtysh_cmd("show evpn access-vlan detail")
    r1.vtysh_cmd("show evpn access-vlan br0new 30")
    check_running(tgen)
    expect(check_access_vlans, r1, *VNIS)
    expect(check_es_evis, r1)


def test_vlan_leaves_after_the_rename(tgen, r1):
    "VLAN 30 leaves the renamed bridge's ports: zebra lets go of it."
    rename_down(r1)
    r1.cmd_raises("bridge vlan del vid 30 dev hostbond1")
    r1.cmd_raises("bridge vlan del vid 30 dev vxlan0")
    expect(check_access_vlans, r1, 100)
    check_running(tgen)


def test_neighbor_after_the_rename(tgen, r1):
    """br0new is up: a neighbor of vlan30 is VNI 300's. zebra finds the EVPN
    of an SVI through the VLAN of its bridge."""
    rename_down(r1)
    r1.cmd_raises("ip link set br0new up")
    r1.cmd_raises("ip link set vlan30 up")
    address, mac = "10.30.0.5", "00:00:5e:00:53:05"

    def check():
        r1.cmd_raises(
            "ip neigh replace %s lladdr %s dev vlan30 nud reachable" % (address, mac)
        )
        out = strict_json(r1, "show evpn arp-cache vni 300 json") or {}
        entry = out.get(address, {})
        if entry.get("type") != "local" or entry.get("mac") != mac:
            return "VNI 300 %s: %s" % (address, entry)
        return None

    expect(check)
    check_running(tgen)


def test_bridge_goes_after_the_rename(tgen, r1):
    "The renamed bridge is deleted: zebra holds none of its VLANs."
    rename_down(r1)
    r1.cmd_raises("ip link del br0new")
    expect(check_access_vlans, r1)
    check_running(tgen)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
