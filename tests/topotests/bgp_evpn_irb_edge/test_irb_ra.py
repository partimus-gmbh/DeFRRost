#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
IPv6 router advertisements for an anycast gateway on a macvlan (mode 2).

VNI 100 is dual-stack on both leaves: vlan100 carries the leaf's unique
MAC and addresses, the IPv4 anycast set lives on gw100 (00:00:5e:00:01:01)
and the IPv6 one on gw100v6 (00:00:5e:00:02:01, link-local fe80::1, no
autoconfigured link-local). zebra sends router advertisements from gw100v6
only, on both leaves, so every RA h1 sees comes from fe80::1 and the
shared MAC: h1 has one default router, whichever leaf it hangs off. The
SVIs never send RAs, so the unique MACs never become routers for h1.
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
    config,
    LEAVES,
    ROOT,
    VLL,
    VMAC4,
    VMAC6,
    add_macvlan,
    addr,
    base_dataplane,
    check_type2,
    check_vteps,
    edit_ok,
    expect,
    host_ports,
    local_fdb,
    mode2_devices,
    services,
    start,
    unique_ip,
    unique_ip6,
    unique_mac,
    vip,
    vip6,
    vpls,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    ),
]

PREFIX6 = "2001:db8:100::/64"


def dataplane(leaf):
    base_dataplane(leaf)
    mode2_devices(leaf, 100)
    addr(leaf, "vlan100", unique_ip6(leaf.name, 100) + "/64")
    add_macvlan(leaf, "gw100v6", "vlan100", VMAC6)
    addr(leaf, "gw100v6", VLL + "/64")
    addr(leaf, "gw100v6", vip6(100) + "/128")
    local_fdb(leaf, VMAC6, 100)
    leaf.cmd_raises("bridge link set dev vxlan0 neigh_suppress on")
    host_ports(leaf)


def irb(leaf):
    return {
        "dataplane": {"linux": {"unique-on-interface": "svi"}},
        "advertise-router-flag": "enable",
        "unique": {
            "ipv4": {"address": [unique_ip(leaf, 100) + "/24"]},
            "ipv6": {"address": [unique_ip6(leaf, 100) + "/64"]},
        },
        "anycast": [
            {
                "name": "gw",
                "ipv4": [vip(100)],
                "ipv6": {"link-local": VLL, "address": [vip6(100)]},
            }
        ],
    }


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(mod, dataplane)
    h1 = tgen.gears["h1"]
    h1.cmd_raises("sysctl -w net.ipv6.conf.h1-eth0.accept_ra=2")
    h1.cmd_raises("sysctl -w net.ipv6.conf.h1-eth0.autoconf=1")


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def h1_default_routers(h1):
    "The (gateway, protocol) of h1's IPv6 default routes."
    out = json.loads(h1.cmd_raises("ip -6 -j route show default") or "[]")
    hops = []
    for r in out:
        if "gateway" in r:
            hops.append((r["gateway"], r.get("protocol")))
        for nh in r.get("nexthops", []):
            hops.append((nh.get("gateway"), r.get("protocol")))
    return hops


def check_one_router(h1):
    hops = h1_default_routers(h1)
    if hops != [(VLL, "ra")]:
        return "h1 default routers: %s" % hops
    out = json.loads(h1.cmd_raises("ip -6 -j neigh show %s dev h1-eth0" % VLL) or "[]")
    if not out:
        return "h1 has no neighbor entry for %s" % VLL
    n = out[0]
    if n.get("lladdr") != VMAC6 or "router" not in n:
        return "h1 neighbor %s: %s" % (VLL, n)
    return None


def check_slaac(h1):
    out = json.loads(h1.cmd_raises("ip -6 -j addr show dev h1-eth0 scope global"))
    for i in out:
        for a in i.get("addr_info", []):
            if a.get("local", "").startswith("2001:db8:100:"):
                return None
    return "h1 has no SLAAC address in %s: %s" % (PREFIX6, out)


def check_ping6(h1, dst):
    out = h1.run("ping -6 -c 1 -W 1 %s" % dst)
    return None if " 0% packet loss" in out else out


def test_evpn_convergence():
    "Both leaves see each other as remote VTEP."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


def test_config():
    "Both leaves advertise the unique and both anycast parts, link-local too."
    tgen = _tgen()
    spine = tgen.gears["spine"]
    for name in LEAVES:
        edit_ok(tgen.gears[name], "merge", ROOT, services(vpls(100, irb(name))))
    for name in LEAVES:
        expect(
            check_type2,
            spine,
            tgen.gears[name],
            100,
            [
                (unique_mac(name, 100), unique_ip(name, 100)),
                (unique_mac(name, 100), unique_ip6(name, 100)),
                (VMAC4, vip(100)),
                (VMAC6, vip6(100)),
                (VMAC6, VLL),
            ],
        )
        # the IPv6 anycast routes carry the router flag
        expect(
            check_type2,
            spine,
            tgen.gears[name],
            100,
            [(VMAC6, vip6(100)), (VMAC6, VLL)],
            must=("Router Flag",),
            only_macs=(VMAC6,),
        )


def test_no_ra_without_config():
    "Without RA config no leaf sends RAs, so h1 has no default router."
    tgen = _tgen()
    h1 = tgen.gears["h1"]
    assert h1_default_routers(h1) == [], h1_default_routers(h1)


def test_ra_from_anycast_macvlan():
    """RAs from gw100v6 on both leaves: h1 gets exactly one default router,
    the shared link-local with the shared MAC and the router flag, and a
    SLAAC address from the advertised prefix. It reaches the anycast and
    both unique IPv6 addresses."""
    tgen = _tgen()
    h1 = tgen.gears["h1"]
    for name in LEAVES:
        config(
            tgen.gears[name],
            "configure terminal\n"
            "interface gw100v6 vrf t10\n"
            "no ipv6 nd suppress-ra\n"
            "ipv6 nd ra-interval 3\n"
            "ipv6 nd prefix %s\n" % PREFIX6,
        )
    expect(check_one_router, h1, count=40)
    expect(check_slaac, h1)
    expect(check_ping6, h1, vip6(100))
    expect(check_ping6, h1, unique_ip6("leaf1", 100))
    expect(check_ping6, h1, unique_ip6("leaf2", 100), count=40)
    # several RA intervals later the router set is still the same one
    for _ in range(3):
        topotest.sleep(3, "next RA interval")
        assert check_one_router(h1) is None, check_one_router(h1)


def test_ra_survives_local_leaf_loss():
    """leaf1 stops sending RAs: h1 keeps the same default router, because
    leaf2's RAs reach it over VXLAN from the same link-local and MAC."""
    tgen = _tgen()
    h1, leaf1 = tgen.gears["h1"], tgen.gears["leaf1"]
    config(
        leaf1, "configure terminal\ninterface gw100v6 vrf t10\nipv6 nd suppress-ra\n"
    )
    for _ in range(3):
        topotest.sleep(3, "next RA interval")
        assert check_one_router(h1) is None, check_one_router(h1)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
