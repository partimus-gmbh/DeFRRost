#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
On a single VXLAN device (a VLAN-aware
bridge, VLAN 30 mapped to VNI 300), a VNI that was VRF RED's L3VNI and
becomes an L2VNI again learns the neighbors of its SVI vlan30. zebra finds
the EVPN of an SVI's neighbor through the access bridge domain of the
VLAN and its VNI; giving the L3VNI back cleared that VNI, and binding the
L2VNI did not restore it.

- classic: vrf RED vni 300 (the L3VNI), then no vni 300 (an L2VNI at once,
  every VNI is admitted);
- model: the legacy L3VNI taken back while no bridge
  domain declares 300 (a model bgpd realizes no l3vni-id), then bd300
  declared.

Each time a neighbor of vlan30 is then a local entry of VNI 300.

r1 alone: br0 with VLANs 10 (VNI 100) and 30 (VNI 300) on vxlan0, the
SVIs vlan10 and vlan30 in VRF RED.

The tests run in order and each starts from the state the one before left.
"""

import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import config, edit_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from evpn_mode_lib import (
    ROOT,
    check_evpn_on,
    check_l2_vnis,
    check_no_l2,
    check_vni_type,
    expect,
    services,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="its subject is a classic bgpd: a classic bgpd on a single VXLAN device"
    ),
]

# The instance of the default VRF: the BGP of l3vpn default.
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
VNIS = {100: 10, 300: 30}
CLASSIC_BGP = (
    "configure terminal\n"
    "router bgp 65000\n"
    " bgp router-id 10.0.0.1\n"
    " no bgp default ipv4-unicast\n"
    " address-family l2vpn evpn\n"
    "  advertise-all-vni\n"
    " exit-address-family\n"
)
MODEL_BGP = {
    "frr-bgp:bgp": {
        "autonomous-system": 65000,
        "router-id": "10.0.0.1",
        "neighbor-defaults": {
            "address-family": {"ipv4-unicast": {"admin-state": "disable"}},
        },
    }
}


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
    r1.cmd_raises("ip link add br0 type bridge stp_state 0 vlan_filtering 1")
    r1.cmd_raises("ip link set br0 type bridge mcast_snooping 0")
    r1.cmd_raises("ip link set br0 up")
    r1.cmd_raises(
        "ip link add vxlan0 type vxlan dstport 4789 local 10.0.0.1 nolearning external"
    )
    r1.cmd_raises("ip link set vxlan0 master br0 addrgenmode none")
    r1.cmd_raises("bridge link set dev vxlan0 vlan_tunnel on")
    r1.cmd_raises("bridge link set dev vxlan0 learning off")
    r1.cmd_raises("bridge vlan del vid 1 dev vxlan0")
    for vni, vid in VNIS.items():
        r1.cmd_raises("bridge vlan add vid %d dev vxlan0" % vid)
        r1.cmd_raises(
            "bridge vlan add vid %d dev vxlan0 tunnel_info id %d" % (vid, vni)
        )
        r1.cmd_raises("bridge vlan add vid %d dev br0 self" % vid)
        r1.cmd_raises("ip link add link br0 name vlan%d type vlan id %d" % (vid, vid))
        r1.cmd_raises("ip link set vlan%d master RED" % vid)
        r1.cmd_raises("ip addr add 10.%d.0.1/24 dev vlan%d" % (vid, vid))
        r1.cmd_raises("ip link set vlan%d up" % vid)
    r1.cmd_raises("ip link set vxlan0 up")
    r1.load_frr_config(
        os.path.join(CWD, "zebra_es/r1/frr.conf"), extra_daemons=["bgpd"]
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def check_backend(router):
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


def neighbor_learned(router, vni, ip, mac):
    """A neighbor of vlan30 in the kernel; a check that zebra has it as a
    local entry of vni with its MAC."""
    vid = VNIS[vni]
    router.cmd_raises(
        "ip neigh replace %s lladdr %s dev vlan%d nud reachable" % (ip, mac, vid)
    )

    def check():
        out = router.vtysh_cmd("show evpn arp-cache vni %d json" % vni, isjson=True)
        entry = out.get(ip)
        if not entry or entry.get("type") != "local" or entry.get("mac") != mac:
            return "VNI %d %s: %s" % (vni, ip, entry)
        return None

    return check


def test_classic_l3vni_back_to_l2(tgen):
    """A classic bgpd: VNI 300 an L2VNI, then VRF RED's L3VNI, then an
    L2VNI again: a neighbor of vlan30 is VNI 300's."""
    r1 = tgen.gears["r1"]
    config(r1, CLASSIC_BGP)
    expect(check_evpn_on, r1, evpnMode="classic", advertiseAllVni=True)
    expect(check_l2_vnis, r1, [100, 300])
    config(r1, "configure terminal\nvrf RED\nvni 300\nexit-vrf\n")
    expect(check_no_l2, r1, 300)
    config(r1, "configure terminal\nvrf RED\nno vni 300\nexit-vrf\n")
    expect(check_vni_type, r1, 300, "L2")
    expect(neighbor_learned(r1, 300, "10.30.0.5", "00:00:5e:00:53:05"))


def test_model_legacy_taken_back_then_declared(tgen):
    """VRF RED's l3vni-id 300 again (the L3VNI under the classic bgpd).
    A model bgpd with bd100 declared: zebra takes the legacy L3VNI back,
    300 is no VNI at all. The l3vni-id removed, bd300 declared: VNI
    300 an L2VNI, a new neighbor of vlan30 is its."""
    r1 = tgen.gears["r1"]
    config(r1, "configure terminal\nvrf RED\nvni 300\nexit-vrf\n")
    expect(check_no_l2, r1, 300)
    edit_ok(r1, "merge", ROOT, services((100,)))
    edit_ok(r1, "merge", BGP, MODEL_BGP)
    r1.net.killRouterDaemons(["bgpd"])
    r1.net.daemons_options["bgpd"] = "--model"
    error = r1.net.startRouterDaemons(["bgpd"], replay_config=False)
    assert error == "", error
    expect(check_backend, r1)
    expect(check_evpn_on, r1, evpnMode="model", declaredDomain=True)
    expect(check_vni_type, r1, 300, None)
    expect(check_l2_vnis, r1, [100])
    # a bridge domain's VNI is no legacy l3vni-id: the l3vni-id goes before
    # a bridge domain declares its VNI
    config(r1, "configure terminal\nvrf RED\nno vni 300\nexit-vrf\n")
    expect(check_vni_type, r1, 300, None)
    edit_ok(r1, "merge", ROOT, services((100, 300)))
    expect(check_vni_type, r1, 300, "L2")
    expect(neighbor_learned(r1, 300, "10.30.0.6", "00:00:5e:00:53:06"))


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
