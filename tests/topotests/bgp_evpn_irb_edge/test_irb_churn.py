#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Churn: commits and device events in quick succession, without waiting for
zebra in between. Only the end state counts, and it must be exactly what
the last commit and the kernel say.

Standard layout of irb_edge_common.py (VNI 100 mode 2, VNI 200 mode 1)
on both leaves, plus host h1 behind leaf1 in VLAN 100 and a second
macvlan gw100b (00:00:5e:00:01:02, 10.0.100.2) on leaf1 for a set that
comes and goes.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.topogen import get_topogen

from irb_edge_common import (
    HOSTS,
    LEAVES,
    ROOT,
    VMAC4,
    VPLS,
    add_macvlan,
    addr,
    any_mac,
    bd,
    check_set_state,
    check_std,
    check_type2,
    check_vteps,
    edit_ok,
    keep_bgp,
    expect,
    host_mac,
    host_ports,
    irb_mode1,
    irb_mode2,
    ping,
    services,
    set_leaf,
    std_dataplane,
    std_services,
    start,
    unique_ip,
    unique_mac,
    vip,
    vpls,
    vpls_merge,
    zebra_mac,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    ),
]

VMAC4_2 = "00:00:5e:00:01:02"
VIP2 = "10.0.100.2"
UMAC = unique_mac("leaf1", 100)
UIP = unique_ip("leaf1", 100)
IRB_MACS = (UMAC, VMAC4, VMAC4_2)
GW2 = {"name": "gw2", "auto-mac-id": 2, "ipv4": [VIP2]}
GW2_XPATH = VPLS.format(bd(100)) + "/irb/anycast[name='gw2']"
MAC_IP = VPLS.format(bd(100)) + "/domain[name='dc']/evpn/mac-ip/advertise"
H1 = HOSTS["h1"]["ip"]


def dataplane(leaf):
    std_dataplane(leaf)
    host_ports(leaf)
    if leaf.name == "leaf1":
        add_macvlan(leaf, "gw100b", "vlan100", VMAC4_2)
        addr(leaf, "gw100b", VIP2 + "/32")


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


def check_irb(tgen, routes):
    """Exactly these IRB routes of leaf1's VNI 100 at the spine, whatever
    host routes there are besides."""
    return check_type2(
        tgen.gears["spine"],
        tgen.gears["leaf1"],
        100,
        routes,
        exact=True,
        only_macs=IRB_MACS,
    )


BASE = [(UMAC, UIP), (VMAC4, vip(100))]


def test_evpn_convergence():
    "Both leaves see each other as remote VTEP on both VNIs."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


def test_baseline():
    "Both leaves take the standard configuration."
    tgen = _tgen()
    for leaf in LEAVES:
        edit_ok(tgen.gears[leaf], "merge", ROOT, std_services(leaf))
    expect(check_irb, tgen, BASE)
    expect(check_std, tgen, "leaf1", (200,), only_irb=True)
    expect(check_std, tgen, "leaf2", only_irb=True)


def test_rapid_set_add_remove():
    """An anycast set added and removed ten times in a row ends removed:
    its route is gone and the other IRB routes are untouched. Five more
    rounds that end with the set added leave its route advertised."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    for _ in range(10):
        edit_ok(leaf1, "merge", ROOT, vpls_merge(100, {"irb": {"anycast": [GW2]}}))
        edit_ok(leaf1, "remove", GW2_XPATH)
    expect(check_irb, tgen, BASE)
    for _ in range(5):
        edit_ok(leaf1, "remove", GW2_XPATH)
        edit_ok(leaf1, "merge", ROOT, vpls_merge(100, {"irb": {"anycast": [GW2]}}))
    expect(check_irb, tgen, BASE + [(VMAC4_2, VIP2)])
    expect(check_set_state, leaf1, 100, "advertised", "anycast", "gw2")
    edit_ok(leaf1, "remove", GW2_XPATH)
    expect(check_irb, tgen, BASE)


def test_routes_flips():
    """advertise routes flipped through none, mac and mac-ip without pause
    ends in exactly the routes of the last value, for the unique and the
    anycast set."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    unique = {"none": [], "mac": [(UMAC, None)], "mac-ip": [(UMAC, UIP)]}
    anycast = {"none": [], "mac": [(VMAC4, None)], "mac-ip": [(VMAC4, vip(100))]}
    for last in ("none", "mac", "mac-ip"):
        for value in ("mac", "none", "mac-ip", "mac", "none", "mac-ip", last):
            set_leaf(leaf1, 100, "irb/unique/advertise/routes", value)
        expect(check_irb, tgen, unique[last] + anycast["mac-ip"])
    for last in ("none", "mac", "mac-ip"):
        for value in ("none", "mac", "mac-ip", "none", "mac", last):
            set_leaf(leaf1, 100, "irb/anycast[name=gw]/advertise/routes", value)
        expect(check_irb, tgen, unique["mac-ip"] + anycast[last])
    edit_ok(leaf1, "remove", VPLS.format(bd(100)) + "/irb/unique/advertise")
    edit_ok(leaf1, "remove", VPLS.format(bd(100)) + "/irb/anycast[name='gw']/advertise")
    expect(check_irb, tgen, BASE)


def test_mac_only_role_change():
    """One commit hands the SVI MAC of VNI 200, advertised MAC-only, from
    the anycast set to the unique set, and another one back. The MAC-only
    route stays throughout, and zebra has the MAC as anycast only while the
    anycast set owns it."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    mac = any_mac(200)
    as_anycast = irb_mode1(200)
    as_anycast["anycast"][0]["advertise"] = {"routes": "mac"}
    as_unique = {
        "dataplane": {"linux": {"unique-on-interface": "svi"}},
        "unique": {"mac": mac, "advertise": {"routes": "mac"}},
    }

    def commit(irb200):
        irb100 = irb_mode2("leaf1", 100)
        edit_ok(
            leaf1,
            "replace",
            ROOT,
            keep_bgp(leaf1, services(vpls(100, irb100), vpls(200, irb200))),
        )

    def role(anycast):
        m = zebra_mac(leaf1, 200, mac) or {}
        if (
            m.get("type") == "local"
            and m.get("macOnly")
            and bool(m.get("irbAnycast")) == anycast
        ):
            return None
        return "leaf1 %s: %s, expected anycast %s" % (mac, m, anycast)

    for irb200, anycast in ((as_anycast, True), (as_unique, False), (as_anycast, True)):
        commit(irb200)
        expect(role, anycast)
        expect(
            check_type2, spine, leaf1, 200, [(mac, None)], exact=True, only_macs=(mac,)
        )
    edit_ok(leaf1, "replace", ROOT, keep_bgp(leaf1, std_services("leaf1")))
    expect(check_irb, tgen, BASE)
    expect(
        check_type2,
        spine,
        leaf1,
        200,
        [(mac, vip(200))],
        exact=True,
        only_macs=(mac,),
    )


def _learn_h1(tgen):
    "leaf1 resolves h1 itself, so h1 is a local host of VNI 100."
    leaf1 = tgen.gears["leaf1"]
    expect(ping, leaf1, H1, vrf="t10")
    mac = host_mac(tgen.gears["h1"])
    expect(
        check_type2,
        tgen.gears["spine"],
        leaf1,
        100,
        [(mac, H1), (mac, None)],
        static=False,
    )
    return mac


def check_none(tgen):
    "No type-2 route of leaf1's VNI 100 at all, hosts included."
    return check_type2(tgen.gears["spine"], tgen.gears["leaf1"], 100, (), exact=True)


def test_mac_ip_disable_with_hosts():
    """mac-ip advertise disable withdraws every type-2 route of the bridge
    domain, the learned host h1 included, and keeps new learning from
    being advertised. VNI 200 is not affected. enable brings back the IRB
    routes and the host."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    mac = _learn_h1(tgen)
    set_leaf(leaf1, 100, "domain[name=dc]/evpn/mac-ip/advertise", "disable")
    expect(check_none, tgen)
    expect(check_set_state, leaf1, 100, "disabled")
    expect(check_std, tgen, "leaf1", (200,), only_irb=True)

    # new learning while disabled stays local
    leaf1.run("ip neigh flush dev vlan100")
    expect(ping, leaf1, H1, vrf="t10")
    expect(check_none, tgen)

    edit_ok(leaf1, "remove", MAC_IP)
    expect(check_irb, tgen, BASE)
    expect(
        check_type2,
        tgen.gears["spine"],
        leaf1,
        100,
        [(mac, H1), (mac, None)],
        static=False,
    )


def test_mac_ip_flaps():
    """mac-ip advertise flipped five times ending disabled leaves nothing,
    five more ending enabled bring every route back, h1 included."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    mac = host_mac(tgen.gears["h1"])
    for _ in range(5):
        set_leaf(leaf1, 100, "domain[name=dc]/evpn/mac-ip/advertise", "disable")
        set_leaf(leaf1, 100, "domain[name=dc]/evpn/mac-ip/advertise", "enable")
    set_leaf(leaf1, 100, "domain[name=dc]/evpn/mac-ip/advertise", "disable")
    expect(check_none, tgen)
    for _ in range(5):
        set_leaf(leaf1, 100, "domain[name=dc]/evpn/mac-ip/advertise", "enable")
        set_leaf(leaf1, 100, "domain[name=dc]/evpn/mac-ip/advertise", "disable")
    edit_ok(leaf1, "remove", MAC_IP)
    expect(check_irb, tgen, BASE)
    expect(
        check_type2,
        tgen.gears["spine"],
        leaf1,
        100,
        [(mac, H1), (mac, None)],
        static=False,
    )


def test_device_flaps():
    """The gateway macvlan flapped ten times and the SVI five times, both
    ending up: exactly the IRB routes again. Ending down: none of the
    device's routes."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    for _ in range(10):
        leaf1.cmd_raises("ip link set gw100 down")
        leaf1.cmd_raises("ip link set gw100 up")
    expect(check_irb, tgen, BASE)
    for _ in range(5):
        leaf1.cmd_raises("ip link set vlan100 down")
        leaf1.cmd_raises("ip link set vlan100 up")
    expect(check_irb, tgen, BASE)
    for _ in range(5):
        leaf1.cmd_raises("ip link set gw100 up")
        leaf1.cmd_raises("ip link set gw100 down")
    expect(check_irb, tgen, [(UMAC, UIP)])
    leaf1.cmd_raises("ip link set gw100 up")
    expect(check_irb, tgen, BASE)


def test_address_flaps():
    """The anycast address deleted and re-added ten times, ending present:
    its route is there. Ending deleted: it is gone."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    for _ in range(10):
        addr(leaf1, "gw100", vip(100) + "/32", add=False)
        addr(leaf1, "gw100", vip(100) + "/32")
    expect(check_irb, tgen, BASE)
    for _ in range(5):
        addr(leaf1, "gw100", vip(100) + "/32", add=False)
        addr(leaf1, "gw100", vip(100) + "/32")
    addr(leaf1, "gw100", vip(100) + "/32", add=False)
    expect(check_irb, tgen, [(UMAC, UIP)])
    addr(leaf1, "gw100", vip(100) + "/32")
    expect(check_irb, tgen, BASE)


def test_bgpd_restart_while_mac_ip_disabled():
    """With mac-ip advertise disabled, a restarted bgpd gets nothing of the
    bridge domain from zebra (VNI 200 comes back as usual). Enabling again
    brings everything."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    mac = host_mac(tgen.gears["h1"])
    set_leaf(leaf1, 100, "domain[name=dc]/evpn/mac-ip/advertise", "disable")
    expect(check_none, tgen)
    kill_router_daemons(tgen, "leaf1", ["bgpd"], save_config=False)
    start_router_daemons(tgen, "leaf1", ["bgpd"])
    expect(check_std, tgen, "leaf1", (200,), only_irb=True, count=90)
    assert check_none(tgen) is None, check_none(tgen)
    edit_ok(leaf1, "remove", MAC_IP)
    expect(check_irb, tgen, BASE)
    expect(ping, leaf1, H1, vrf="t10")
    expect(
        check_type2,
        tgen.gears["spine"],
        leaf1,
        100,
        [(mac, H1)],
        static=False,
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
