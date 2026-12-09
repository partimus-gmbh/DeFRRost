#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Configuration edge cases of the IRB sets, end to end: two anycast sets with
anycast-on-svi, a dual-stack anycast set with auto MACs as secondary set
(two macvlans, one per family), and the commits that the YANG musts and
mgmtd's candidate checks refuse. A refused commit must leave the running
configuration and the advertised routes as they were.

leaf1 only. VNI 100 is mode 2 with a dual-stack unique set (vlan100), the
IPv4 macvlan gw100 (00:00:5e:00:01:01) and the IPv6 macvlan gw100v6
(00:00:5e:00:02:01). VNI 200 has the shared MAC on vlan200 and a second
anycast MAC on the macvlan gw200b (00:00:5e:00:01:05).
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
    edit_refused,
    MODULE,
    ROOT,
    VLL,
    VMAC4,
    VMAC6,
    VPLS,
    add_macvlan,
    addr,
    any_mac,
    eui64_ll,
    base_dataplane,
    bd,
    check_set_state,
    check_type2,
    check_vteps,
    edit_ok,
    expect,
    mode1_devices,
    mode2_devices,
    running_services,
    services,
    set_leaf,
    start,
    unique_ip,
    unique_ip6,
    unique_mac,
    vip,
    vip6,
    vpls,
    vpls_merge,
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
UIP6 = unique_ip6("leaf1", 100)
MAC_B = "00:00:5e:00:01:05"
VIP_B = "10.0.200.5"


def dataplane(leaf):
    base_dataplane(leaf)
    mode2_devices(leaf, 100)
    addr(leaf, "vlan100", unique_ip6(leaf.name, 100) + "/64")
    gw6 = add_macvlan(leaf, "gw100v6", "vlan100", VMAC6)
    addr(leaf, gw6, vip6(100) + "/128")
    addr(leaf, gw6, VLL + "/64")
    mode1_devices(leaf, 200)
    add_macvlan(leaf, "gw200b", "vlan200", MAC_B)
    addr(leaf, "gw200b", VIP_B + "/32")


def irb100():
    return {
        "dataplane": {"linux": {"unique-on-interface": "svi"}},
        "unique": {
            "ipv4": {"address": [UIP + "/24"]},
            "ipv6": {"address": [UIP6 + "/64"]},
        },
        "anycast": [
            {
                "name": "gw",
                "ipv4": [vip(100)],
                "ipv6": {"link-local": VLL, "address": [vip6(100)]},
            }
        ],
    }


def irb200():
    return {
        "unsolicited-neighbor-learning": "enable",
        "dataplane": {"linux": {"anycast-on-svi": "a"}},
        "anycast": [
            {"name": "a", "mac": any_mac(200), "ipv4": [vip(200)]},
            {"name": "b", "auto-mac-id": 5, "ipv4": [VIP_B]},
        ],
    }


# vlan100's own link-local comes with link-local auto (the unique default)
ULL = (UMAC, eui64_ll(UMAC))
R100 = [
    (UMAC, UIP),
    (UMAC, UIP6),
    ULL,
    (VMAC4, vip(100)),
    (VMAC6, vip6(100)),
    (VMAC6, VLL),
]
R200 = [(any_mac(200), vip(200)), (MAC_B, VIP_B)]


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


def check_routes(tgen):
    spine, leaf1 = tgen.gears["spine"], tgen.gears["leaf1"]
    for vni, routes in ((100, R100), (200, R200)):
        r = check_type2(spine, leaf1, vni, routes, exact=True)
        if r:
            return r
    return None


def anycast_oper(leaf, vni, name):
    out = leaf.vtysh_cmd(
        "show mgmt get-data %s with-config json" % VPLS.format(bd(vni)), isjson=True
    )
    for l3vpn in out.get(MODULE, {}).get("l3vpn", []):
        for v in l3vpn.get("vpls", []):
            for a in v.get("irb", {}).get("anycast", []):
                if a["name"] == name:
                    return a
    return {}


def test_evpn_convergence():
    "Both leaves see each other as remote VTEP on both VNIs."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


def test_config():
    "leaf1 takes the configuration and advertises every set."
    tgen = _tgen()
    edit_ok(
        tgen.gears["leaf1"],
        "merge",
        ROOT,
        services(vpls(100, irb100()), vpls(200, irb200())),
    )
    expect(check_routes, tgen)


def test_dual_stack_anycast_auto_secondary():
    """The dual-stack anycast set with mac auto uses 00:00:5e:00:01:01 for
    IPv4 and 00:00:5e:00:02:01 for IPv6, each on its own macvlan. With
    routes mac it sends one MAC-only route per MAC. Losing the IPv6 macvlan
    withdraws the IPv6 routes only and reads no-device."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    gw = anycast_oper(leaf1, 100, "gw")
    assert gw.get("oper-mac-ipv4") == VMAC4 and gw.get("oper-mac-ipv6") == VMAC6, gw
    expect(check_set_state, leaf1, 100, "advertised", "anycast")

    set_leaf(leaf1, 100, "irb/anycast[name=gw]/advertise/routes", "mac")
    expect(
        check_type2,
        spine,
        leaf1,
        100,
        [(UMAC, UIP), (UMAC, UIP6), ULL, (VMAC4, None), (VMAC6, None)],
        exact=True,
    )
    edit_ok(leaf1, "remove", VPLS.format(bd(100)) + "/irb/anycast[name='gw']/advertise")
    expect(check_routes, tgen)

    leaf1.cmd_raises("ip link del gw100v6")
    expect(
        check_type2,
        spine,
        leaf1,
        100,
        [(UMAC, UIP), (UMAC, UIP6), ULL, (VMAC4, vip(100))],
        exact=True,
    )
    expect(check_set_state, leaf1, 100, "no-device", "anycast", detail=VMAC6)
    add_macvlan(leaf1, "gw100v6", "vlan100", VMAC6)
    addr(leaf1, "gw100v6", vip6(100) + "/128")
    addr(leaf1, "gw100v6", VLL + "/64")
    expect(check_routes, tgen)


def test_two_anycast_sets_anycast_on_svi():
    """anycast-on-svi a puts set a on vlan200 and b on its macvlan. Naming
    b instead asks for b's MAC on the SVI and a's on a macvlan, which the
    kernel does not have: both read no-device and nothing is advertised.
    Back to a restores both routes."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    expect(check_set_state, leaf1, 200, "advertised", "anycast", "a")
    expect(check_set_state, leaf1, 200, "advertised", "anycast", "b")
    set_leaf(leaf1, 200, "irb/dataplane/linux/anycast-on-svi", "b")
    expect(check_type2, spine, leaf1, 200, (), exact=True)
    expect(check_set_state, leaf1, 200, "no-device", "anycast", "a")
    expect(check_set_state, leaf1, 200, "no-device", "anycast", "b")
    set_leaf(leaf1, 200, "irb/dataplane/linux/anycast-on-svi", "a")
    expect(check_routes, tgen)


def test_unique_set_as_secondary():
    """With unique-on-interface macvlan the unique set uses its configured MAC on a
    macvlan. It reads no-device until that macvlan exists, then its route
    is advertised next to the anycast routes. Removing it withdraws the
    route again."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    umac = unique_mac("leaf1", 200)
    uip = unique_ip("leaf1", 200)
    unique = {"mac": umac, "ipv4": {"address": [uip + "/24"]}}
    edit_ok(leaf1, "merge", ROOT, vpls_merge(200, {"irb": {"unique": unique}}))
    expect(check_set_state, leaf1, 200, "no-device", detail=umac)
    expect(check_type2, spine, leaf1, 200, R200, exact=True)
    add_macvlan(leaf1, "u200", "vlan200", umac)
    addr(leaf1, "u200", uip + "/24")
    expect(check_type2, spine, leaf1, 200, R200 + [(umac, uip)], exact=True)
    expect(check_set_state, leaf1, 200, "advertised")
    edit_ok(leaf1, "remove", VPLS.format(bd(200)) + "/irb/unique")
    expect(check_type2, spine, leaf1, 200, R200, exact=True)
    leaf1.cmd_raises("ip link del u200")
    expect(check_routes, tgen)


def refused(tgen, op, xpath, data, message):
    """A commit mgmtd must refuse with message, the running and candidate
    configuration and the routes unchanged (edit_refused())."""
    edit_refused(
        tgen.gears["leaf1"],
        op,
        xpath,
        data,
        message,
        ROOT,
        unchanged=lambda: expect(check_routes, tgen),
    )


def new_vpls(irb):
    "A merge creating bridge domain bd300 with irb."
    return (
        "merge",
        ROOT,
        vpls_merge(300, {"domain": vpls(300)["domain"], "irb": irb}),
    )


def _refuse_new(tgen, irb, message):
    op, xpath, data = new_vpls(irb)
    refused(tgen, op, xpath, data, message)


GW300 = {"name": "g", "mac": "02:00:00:00:00:03", "ipv4": ["10.0.30.1"]}


def test_refuse_anycast_on_svi_without_learning():
    "An anycast set on the SVI needs unsolicited-neighbor-learning."
    _refuse_new(_tgen(), {"anycast": [GW300]}, "'unsolicited-neighbor-learning enable'")


def test_refuse_two_sets_without_anycast_on_svi():
    "Two anycast sets under unique-on-interface macvlan need anycast-on-svi."
    irb = {
        "unsolicited-neighbor-learning": "enable",
        "anycast": [GW300, dict(GW300, name="h", mac="02:00:00:00:00:04")],
    }
    _refuse_new(_tgen(), irb, "anycast-on-svi names the set on the SVI")


def test_refuse_removing_anycast_on_svi():
    "Removing anycast-on-svi of bd200, which has two sets, is refused."
    tgen = _tgen()
    refused(
        tgen,
        "remove",
        VPLS.format(bd(200)) + "/irb/dataplane/linux/anycast-on-svi",
        None,
        "anycast-on-svi names the set on the SVI",
    )


def test_refuse_unique_v4_missing():
    "unique-on-interface svi with an IPv4 anycast set needs a unique IPv4 address."
    irb = {"dataplane": {"linux": {"unique-on-interface": "svi"}}, "anycast": [GW300]}
    _refuse_new(_tgen(), irb, "IPv4 anycast addresses need a unique IPv4")


def test_refuse_unique_v6_missing():
    "unique-on-interface svi with an IPv6 anycast set needs a unique IPv6 address."
    irb = {
        "dataplane": {"linux": {"unique-on-interface": "svi"}},
        "unique": {"ipv4": {"address": ["10.0.30.11/24"]}},
        "anycast": [{"name": "g", "ipv6": {"link-local": "fe80::3"}}],
    }
    _refuse_new(_tgen(), irb, "IPv6 anycast addresses need a unique IPv6")


def test_refuse_unique_auto_mac_on_secondary():
    """unique-on-interface macvlan with unique addresses needs an explicit
    unique/mac: the unique set is a macvlan then."""
    irb = {
        "unsolicited-neighbor-learning": "enable",
        "unique": {"ipv4": {"address": ["10.0.30.11/24"]}},
        "anycast": [GW300],
    }
    _refuse_new(_tgen(), irb, "the unique addresses live on a macvlan")


def test_refuse_anycast_without_address():
    "An anycast set needs an address."
    irb = {
        "unsolicited-neighbor-learning": "enable",
        "anycast": [{"name": "g", "mac": "02:00:00:00:00:03"}],
    }
    _refuse_new(_tgen(), irb, "An anycast set needs at least one address.")


def test_refuse_dual_stack_svi_auto_mac():
    "A dual-stack anycast set on the SVI with mac auto would need two MACs."
    irb = {
        "unsolicited-neighbor-learning": "enable",
        "anycast": [
            {
                "name": "g",
                "ipv4": ["10.0.30.1"],
                "ipv6": {"address": ["2001:db8:30::1"]},
            }
        ],
    }
    _refuse_new(_tgen(), irb, "which has one MAC")


def test_refuse_anycast_mac_is_unique_mac():
    "An anycast set may not use the configured unique MAC."
    irb = {
        "dataplane": {"linux": {"unique-on-interface": "svi"}},
        "unique": {"mac": "02:00:00:00:00:03", "ipv4": {"address": ["10.0.30.11/24"]}},
        "anycast": [GW300],
    }
    _refuse_new(_tgen(), irb, "uses the unique MAC 02:00:00:00:00:03")


def test_refuse_same_auto_mac():
    "Two IPv4 sets with the same auto-mac-id share the auto MAC."
    irb = {
        "dataplane": {"linux": {"unique-on-interface": "svi"}},
        "unique": {"ipv4": {"address": ["10.0.30.11/24"]}},
        "anycast": [
            {"name": "g", "ipv4": ["10.0.30.1"]},
            {"name": "h", "ipv4": ["10.0.30.2"]},
        ],
    }
    _refuse_new(_tgen(), irb, "both use MAC 00:00:5e:00:01:01")


def test_refuse_address_in_two_anycast_sets():
    """Two anycast sets with different MACs may not claim one address: EVPN
    binds one MAC to an address, so one set would silently lose it."""
    irb = {
        "dataplane": {"linux": {"unique-on-interface": "svi"}},
        "unique": {"ipv4": {"address": ["10.0.30.11/24"]}},
        "anycast": [
            dict(GW300, name="g"),
            dict(GW300, name="h", mac="02:00:00:00:00:04"),
        ],
    }
    _refuse_new(_tgen(), irb, "Address 10.0.30.1 is in anycast set g and anycast set h")


def test_refuse_address_in_unique_and_anycast_set():
    "The unique set and an anycast set may not claim one address."
    irb = {
        "dataplane": {"linux": {"unique-on-interface": "svi"}},
        "unique": {"ipv4": {"address": ["10.0.30.1/24"]}},
        "anycast": [GW300],
    }
    _refuse_new(_tgen(), irb, "Address 10.0.30.1 is in ")


def test_refuse_link_local_in_two_sets():
    "Two IPv6 anycast sets may not configure the same link-local."
    irb = {
        "dataplane": {"linux": {"unique-on-interface": "svi"}},
        "unique": {"ipv6": {"address": ["2001:db8:30::11/64"]}},
        "anycast": [
            {
                "name": "g",
                "mac": "02:00:00:00:00:03",
                "ipv6": {"link-local": "fe80::3"},
            },
            {
                "name": "h",
                "mac": "02:00:00:00:00:04",
                "ipv6": {"link-local": "fe80::3"},
            },
        ],
    }
    _refuse_new(_tgen(), irb, "Address fe80::3 is in anycast set g and anycast set h")


def test_refuse_link_local_outside_fe80():
    "A link-local must be an fe80:: address."
    irb = {
        "dataplane": {"linux": {"unique-on-interface": "svi"}},
        "unique": {"ipv6": {"link-local": "2001:db8::1"}},
    }
    _refuse_new(_tgen(), irb, "link-local must be an fe80:: address.")


def test_refuse_anycast_on_svi_with_unique_on_svi():
    "anycast-on-svi names nothing to put on the SVI when the unique set is there."
    irb = {
        "dataplane": {"linux": {"unique-on-interface": "svi", "anycast-on-svi": "g"}},
        "unique": {"ipv4": {"address": ["10.0.30.11/24"]}},
        "anycast": [GW300],
    }
    _refuse_new(_tgen(), irb, "anycast-on-svi needs 'unique-on-interface macvlan'.")


def test_refuse_anycast_on_svi_unknown_set():
    "anycast-on-svi must name a configured set."
    tgen = _tgen()
    refused(
        tgen,
        "merge",
        ROOT,
        vpls_merge(
            200, {"irb": {"dataplane": {"linux": {"anycast-on-svi": "nosuch"}}}}
        ),
        "rror",
    )


def test_routes_after_refusals():
    "After all refusals leaf1 still sends exactly its routes."
    tgen = _tgen()
    expect(check_routes, tgen)
    cfg = running_services(tgen.gears["leaf1"])
    assert bd(300) not in str(cfg), cfg


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
