#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Order of configuration and kernel devices for one mode 2 bridge domain
(VNI 100 on leaf1, unique set on the SVI vlan100, anycast set on the macvlan
gw100). Whatever comes first, the end state is the same: the spine has
exactly the unique and the anycast MAC/IP route of leaf1, both static, and
both sets read advertised. Every case starts and ends without devices and
without the IRB of the bridge domain, so a case also pins that teardown
leaves nothing behind. bd100 itself stays declared (frr.conf): VNI 100
stays a bridge domain of the fabric.

Topology and helpers in irb_edge_common.py.
"""

import json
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
    ROOT,
    VMAC4,
    VPLS,
    addr,
    add_macvlan,
    add_svi,
    base_dataplane,
    bd,
    check_bgp_up,
    check_set_state,
    check_type2,
    check_vteps,
    edit_ok,
    expect,
    irb_mode2,
    services,
    start,
    unique_ip,
    unique_mac,
    vip,
    vni_map,
    vni_rd,
    vpls,
    zebra_mac,
    zebra_neigh,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    ),
]

VNI = 100
L1 = "leaf1"
UMAC = unique_mac(L1, VNI)
UIP = unique_ip(L1, VNI)
END = [(UMAC, UIP), (VMAC4, vip(VNI))]


def dataplane(leaf):
    """leaf1 starts without the VLAN to VNI mapping, see
    test_vni_after_config."""
    if leaf.name == L1:
        base_dataplane(leaf, vnis=())
        leaf.cmd_raises("bridge vlan add vid %d dev bridge self" % VNI)
    else:
        base_dataplane(leaf, vnis=(VNI,))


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
# steps
#


def svi(leaf, up=True, vrf="t10"):
    add_svi(leaf, VNI, UMAC, vrf=vrf, up=up)


def svi_addr(leaf):
    addr(leaf, "vlan100", UIP + "/24")


def gw(leaf, up=True):
    add_macvlan(leaf, "gw100", "vlan100", VMAC4, up=up)


def gw_addr(leaf):
    addr(leaf, "gw100", vip(VNI) + "/32")


def config(leaf):
    edit_ok(leaf, "merge", ROOT, services(vpls(VNI, irb_mode2(L1, VNI))))


def svi_state(leaf):
    out = json.loads(
        leaf.vtysh_cmd("show mgmt get-data %s with-config json" % VPLS.format(bd(VNI)))
    )
    for l3vpn in out.get("frr-services:services", {}).get("l3vpn", []):
        for v in l3vpn.get("vpls", []):
            return v.get("irb", {}).get("svi-state")
    return None


def check_svi_state(leaf, state):
    got = svi_state(leaf)
    return None if got == state else "svi-state %s, expected %s" % (got, state)


def check_end_state(tgen):
    "The one end state every order must reach."
    leaf1, spine = tgen.gears[L1], tgen.gears["spine"]
    expect(check_type2, spine, leaf1, VNI, END, exact=True)
    expect(check_set_state, leaf1, VNI, "advertised")
    expect(check_set_state, leaf1, VNI, "advertised", "anycast")
    for mac in (UMAC, VMAC4):
        m = zebra_mac(leaf1, VNI, mac)
        assert m and m.get("type") == "local" and m.get("irb"), m
    for ip, mac in ((UIP, UMAC), (vip(VNI), VMAC4)):
        n = zebra_neigh(leaf1, VNI, ip)
        assert n and n.get("type") == "local" and n.get("mac") == mac, n


def teardown_case(tgen):
    """Remove the bridge domain's IRB and the devices: no type-2 route of
    leaf1 is left and zebra holds no IRB MAC any more."""
    leaf1, spine = tgen.gears[L1], tgen.gears["spine"]
    edit_ok(leaf1, "remove", VPLS.format(bd(VNI)) + "/irb")
    leaf1.run("ip link del gw100")
    leaf1.run("ip link del vlan100")
    expect(check_type2, spine, leaf1, VNI, (), exact=True)

    def no_irb_macs():
        for mac in (UMAC, VMAC4):
            m = zebra_mac(leaf1, VNI, mac)
            if m:
                return "zebra still has %s: %s" % (mac, m)
        return None

    expect(no_irb_macs)


#
# tests
#


def test_vni_after_config():
    """The VXLAN device does not carry the VNI yet (no-vxlan-device) while
    devices and configuration are in place. Mapping the VNI brings the
    routes. First test: leaf1 starts without the mapping."""
    tgen = _tgen()
    leaf1 = tgen.gears[L1]
    expect(check_bgp_up, tgen, count=60)
    svi(leaf1)
    svi_addr(leaf1)
    gw(leaf1)
    gw_addr(leaf1)
    config(leaf1)
    expect(check_svi_state, leaf1, "no-vxlan-device")
    expect(check_set_state, leaf1, VNI, "not-bound")
    vni_map(leaf1, VNI)
    check_end_state(tgen)
    teardown_case(tgen)


def test_evpn_convergence():
    "Both leaves see each other as remote VTEP of VNI 100."
    tgen = _tgen()
    expect(check_vteps, tgen, (VNI,), count=60)


def test_devices_then_config():
    "Devices with addresses first, configuration last."
    tgen = _tgen()
    leaf1 = tgen.gears[L1]
    svi(leaf1)
    svi_addr(leaf1)
    gw(leaf1)
    gw_addr(leaf1)
    config(leaf1)
    check_end_state(tgen)
    teardown_case(tgen)


def test_config_then_devices():
    """Configuration first: the bridge domain has no SVI (no-svi,
    not-bound) until the devices come, one by one."""
    tgen = _tgen()
    leaf1 = tgen.gears[L1]
    config(leaf1)
    expect(check_svi_state, leaf1, "no-svi")
    expect(check_set_state, leaf1, VNI, "not-bound")
    svi(leaf1)
    svi_addr(leaf1)
    gw(leaf1)
    gw_addr(leaf1)
    check_end_state(tgen)
    teardown_case(tgen)


def test_addresses_after_config():
    """Devices without addresses, then configuration (address-missing for
    both sets), then the addresses."""
    tgen = _tgen()
    leaf1, spine = tgen.gears[L1], tgen.gears["spine"]
    svi(leaf1)
    gw(leaf1)
    config(leaf1)
    expect(check_set_state, leaf1, VNI, "address-missing", detail=UIP)
    expect(check_set_state, leaf1, VNI, "address-missing", "anycast", detail=vip(VNI))
    expect(check_type2, spine, leaf1, VNI, (), exact=True)
    gw_addr(leaf1)
    svi_addr(leaf1)
    check_end_state(tgen)
    teardown_case(tgen)


def test_addresses_on_down_devices_before_config():
    """Addresses on devices that are down, then configuration
    (device-down), then the devices come up."""
    tgen = _tgen()
    leaf1, spine = tgen.gears[L1], tgen.gears["spine"]
    svi(leaf1, up=False)
    svi_addr(leaf1)
    gw(leaf1, up=False)
    gw_addr(leaf1)
    config(leaf1)
    expect(check_type2, spine, leaf1, VNI, (), exact=True)
    expect(check_svi_state, leaf1, "no-svi")
    leaf1.cmd_raises("ip link set vlan100 up")
    expect(check_set_state, leaf1, VNI, "device-down", "anycast")
    expect(check_type2, spine, leaf1, VNI, [END[0]], exact=True)
    leaf1.cmd_raises("ip link set gw100 up")
    check_end_state(tgen)
    teardown_case(tgen)


def test_macvlan_after_config():
    """The SVI is there at commit time, the macvlan comes later: the
    anycast set reads no-device until then, the unique set is advertised
    meanwhile."""
    tgen = _tgen()
    leaf1, spine = tgen.gears[L1], tgen.gears["spine"]
    svi(leaf1)
    svi_addr(leaf1)
    config(leaf1)
    expect(check_set_state, leaf1, VNI, "no-device", "anycast", detail=VMAC4)
    expect(check_type2, spine, leaf1, VNI, [END[0]], exact=True)
    gw(leaf1)
    gw_addr(leaf1)
    check_end_state(tgen)
    teardown_case(tgen)


def test_svi_into_vrf_after_config():
    """The SVI sits in the default VRF at commit time (vrf-mismatch,
    nothing advertised) and is moved into t10 afterwards."""
    tgen = _tgen()
    leaf1, spine = tgen.gears[L1], tgen.gears["spine"]
    svi(leaf1, vrf=None)
    svi_addr(leaf1)
    gw(leaf1)
    gw_addr(leaf1)
    config(leaf1)
    expect(check_svi_state, leaf1, "vrf-mismatch")
    expect(check_set_state, leaf1, VNI, "not-bound")
    expect(check_type2, spine, leaf1, VNI, (), exact=True)
    leaf1.cmd_raises("ip link set vlan100 master t10")
    out = leaf1.cmd_raises("ip -j addr show dev vlan100")
    assert UIP in out, "the VRF move dropped the address: %s" % out
    check_end_state(tgen)
    teardown_case(tgen)


def test_svi_recreated_under_config():
    """Deleting the SVI (and with it the macvlan) under a standing
    configuration withdraws both routes. Recreating the devices brings the
    same end state back."""
    tgen = _tgen()
    leaf1, spine = tgen.gears[L1], tgen.gears["spine"]
    svi(leaf1)
    svi_addr(leaf1)
    gw(leaf1)
    gw_addr(leaf1)
    config(leaf1)
    check_end_state(tgen)
    leaf1.cmd_raises("ip link del vlan100")
    expect(check_type2, spine, leaf1, VNI, (), exact=True)
    expect(check_set_state, leaf1, VNI, "not-bound")
    svi(leaf1)
    svi_addr(leaf1)
    gw(leaf1)
    gw_addr(leaf1)
    check_end_state(tgen)
    teardown_case(tgen)


def test_last_vni_unmapped():
    """Removing the only VLAN to VNI mapping of vxlan0 under a standing
    configuration withdraws the routes and unbinds the bridge domain
    (no-vxlan-device), like any other way of losing the VNI."""
    tgen = _tgen()
    leaf1, spine = tgen.gears[L1], tgen.gears["spine"]
    svi(leaf1)
    svi_addr(leaf1)
    gw(leaf1)
    gw_addr(leaf1)
    config(leaf1)
    check_end_state(tgen)
    rd = vni_rd(leaf1, VNI)
    vni_map(leaf1, VNI, add=False)
    expect(check_svi_state, leaf1, "no-vxlan-device")
    expect(check_type2, spine, leaf1, VNI, (), exact=True, rd=rd)
    vni_map(leaf1, VNI)
    check_end_state(tgen)
    teardown_case(tgen)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
