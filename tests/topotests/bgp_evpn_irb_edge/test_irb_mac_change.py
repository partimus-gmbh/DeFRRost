#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
MAC changes of the devices carrying IRB sets and of the configured MACs.
A route for the old MAC must be withdrawn when the new one is advertised:
peers bind one MAC per IP, so a stale old-MAC route would keep the address
bound to a MAC nobody answers for (the old bgp_evpn_gw_mac_change pin).

Standard layout of irb_edge_common.py: VNI 100 mode 2 (vlan100 unique,
macvlan gw100 anycast), VNI 200 mode 1 (anycast on vlan200).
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
    LEAVES,
    ROOT,
    VMAC4,
    VPLS,
    any_mac,
    bd,
    check_set_state,
    check_std,
    check_type2,
    check_vteps,
    edit_ok,
    expect,
    set_leaf,
    std_dataplane,
    std_services,
    start,
    unique_ip,
    unique_mac,
    vip,
    zebra_neigh,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    ),
]

UMAC = unique_mac("leaf1", 100)
UIP = unique_ip("leaf1", 100)
NEW_UMAC = "02:be:ef:00:01:99"
VMAC4_2 = "00:00:5e:00:01:02"
CFG_MAC = "02:aa:00:00:00:01"
GW = (VMAC4, vip(100))


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, std_dataplane)


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def check_remote_binding(leaf2, ip, mac):
    "leaf2 binds leaf1's address to mac as a remote neighbor."
    n = zebra_neigh(leaf2, 100, ip)
    if not n or n.get("type") != "remote" or n.get("mac") != mac:
        return "leaf2 %s: %s, expected remote %s" % (ip, n, mac)
    return None


def test_evpn_convergence():
    "Both leaves see each other as remote VTEP on both VNIs."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


def test_baseline():
    "Both leaves send exactly their IRB routes."
    tgen = _tgen()
    for leaf in LEAVES:
        edit_ok(tgen.gears[leaf], "merge", ROOT, std_services(leaf))
    for leaf in LEAVES:
        expect(check_std, tgen, leaf)
    expect(check_remote_binding, tgen.gears["leaf2"], UIP, UMAC)


def test_svi_mac_change():
    """unique mac auto follows the SVI: a MAC change of vlan100 withdraws
    the unique route for the old MAC and advertises the new one, and leaf2
    rebinds leaf1's unique address to the new MAC. Changing it back
    restores the original route."""
    tgen = _tgen()
    leaf1, leaf2, spine = tgen.gears["leaf1"], tgen.gears["leaf2"], tgen.gears["spine"]
    leaf1.cmd_raises("ip link set vlan100 address %s" % NEW_UMAC)
    expect(check_type2, spine, leaf1, 100, [(NEW_UMAC, UIP), GW], exact=True)
    expect(check_remote_binding, leaf2, UIP, NEW_UMAC)
    leaf1.cmd_raises("ip link set vlan100 address %s" % UMAC)
    expect(check_type2, spine, leaf1, 100, [(UMAC, UIP), GW], exact=True)
    expect(check_remote_binding, leaf2, UIP, UMAC)


def test_svi_mac_change_mac_only():
    """With advertise routes mac the unique set sends one MAC-only route,
    which moves with the SVI MAC as well."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    set_leaf(leaf1, 100, "irb/unique/advertise/routes", "mac")
    expect(check_type2, spine, leaf1, 100, [(UMAC, None), GW], exact=True)
    leaf1.cmd_raises("ip link set vlan100 address %s" % NEW_UMAC)
    expect(check_type2, spine, leaf1, 100, [(NEW_UMAC, None), GW], exact=True)
    leaf1.cmd_raises("ip link set vlan100 address %s" % UMAC)
    expect(check_type2, spine, leaf1, 100, [(UMAC, None), GW], exact=True)
    edit_ok(leaf1, "remove", VPLS.format(bd(100)) + "/irb/unique/advertise")
    expect(check_type2, spine, leaf1, 100, [(UMAC, UIP), GW], exact=True)


def test_svi_mac_change_while_down():
    """A MAC change while the SVI is down: nothing is advertised while
    down, and after up only the new MAC's route appears."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    leaf1.cmd_raises("ip link set vlan100 down")
    expect(check_type2, spine, leaf1, 100, (), exact=True)
    leaf1.cmd_raises("ip link set vlan100 address %s" % NEW_UMAC)
    leaf1.cmd_raises("ip link set vlan100 up")
    expect(check_type2, spine, leaf1, 100, [(NEW_UMAC, UIP), GW], exact=True)
    leaf1.cmd_raises("ip link set vlan100 address %s" % UMAC)
    expect(check_type2, spine, leaf1, 100, [(UMAC, UIP), GW], exact=True)


def test_macvlan_mac_change():
    """The macvlan changes its MAC away from the anycast set's: the anycast
    route is withdrawn (no-device). Configuring auto-mac-id 2, whose auto MAC the
    macvlan now has, advertises the route with the new MAC. Then back."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    leaf1.cmd_raises("ip link set gw100 address %s" % VMAC4_2)
    expect(check_type2, spine, leaf1, 100, [(UMAC, UIP)], exact=True)
    expect(check_set_state, leaf1, 100, "no-device", "anycast", detail=VMAC4)
    set_leaf(leaf1, 100, "irb/anycast[name=gw]/auto-mac-id", 2)
    expect(
        check_type2, spine, leaf1, 100, [(UMAC, UIP), (VMAC4_2, vip(100))], exact=True
    )
    expect(check_set_state, leaf1, 100, "advertised", "anycast")

    edit_ok(
        leaf1, "remove", VPLS.format(bd(100)) + "/irb/anycast[name='gw']/auto-mac-id"
    )
    expect(check_type2, spine, leaf1, 100, [(UMAC, UIP)], exact=True)
    leaf1.cmd_raises("ip link set gw100 address %s" % VMAC4)
    expect(check_type2, spine, leaf1, 100, [(UMAC, UIP), GW], exact=True)


def test_irb_mac_config_change():
    """The configured anycast MAC changes first (no-device, old route
    withdrawn), the macvlan follows (new route). Then back to auto."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    set_leaf(leaf1, 100, "irb/anycast[name=gw]/mac", CFG_MAC)
    expect(check_type2, spine, leaf1, 100, [(UMAC, UIP)], exact=True)
    expect(check_set_state, leaf1, 100, "no-device", "anycast", detail=CFG_MAC)
    leaf1.cmd_raises("ip link set gw100 address %s" % CFG_MAC)
    expect(
        check_type2, spine, leaf1, 100, [(UMAC, UIP), (CFG_MAC, vip(100))], exact=True
    )

    edit_ok(leaf1, "remove", VPLS.format(bd(100)) + "/irb/anycast[name='gw']/mac")
    expect(check_type2, spine, leaf1, 100, [(UMAC, UIP)], exact=True)
    leaf1.cmd_raises("ip link set gw100 address %s" % VMAC4)
    expect(check_type2, spine, leaf1, 100, [(UMAC, UIP), GW], exact=True)


def test_unique_mac_configured():
    """unique mac set explicitly to the SVI's MAC keeps the route. A
    configured MAC the SVI does not have withdraws it (no-device), and
    removing the leaf restores it."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    set_leaf(leaf1, 100, "irb/unique/mac", UMAC)
    expect(check_set_state, leaf1, 100, "advertised")
    expect(check_type2, spine, leaf1, 100, [(UMAC, UIP), GW], exact=True)
    set_leaf(leaf1, 100, "irb/unique/mac", NEW_UMAC)
    expect(check_set_state, leaf1, 100, "no-device", detail=NEW_UMAC)
    expect(check_type2, spine, leaf1, 100, [GW], exact=True)
    edit_ok(leaf1, "remove", VPLS.format(bd(100)) + "/irb/unique/mac")
    expect(check_type2, spine, leaf1, 100, [(UMAC, UIP), GW], exact=True)


def test_anycast_svi_mac_change():
    """Mode 1: the SVI carries the anycast set's configured MAC. Changing
    the SVI MAC withdraws the route (no-device), changing it back restores
    it."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    leaf1.cmd_raises("ip link set vlan200 address 02:00:00:00:c8:99")
    expect(check_type2, spine, leaf1, 200, (), exact=True)
    expect(check_set_state, leaf1, 200, "no-device", "anycast", detail=any_mac(200))
    leaf1.cmd_raises("ip link set vlan200 address %s" % any_mac(200))
    expect(check_std, tgen, "leaf1")
    expect(check_std, tgen, "leaf2")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
