#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Topology, fixtures and helpers of the
test_irb_router_advertisement_source_*.py modules.

The source of an IRB's router advertisements, and when the router leaves.

VNI 100 as in test_irb_router_advertisement.py: vlan100 with the leaf's
unique MAC and addresses (its link-local is the kernel's, from the MAC),
anycast set gw on the macvlans gw100 and gw100v6 (fe80::1). gw100b
(00:00:5e:00:02:02, fe80::2) is there for a second anycast set. h1 is
behind leaf1.

VNI 200 has the default layout: the anycast set is on the SVI vlan200 with
a shared MAC, and its link-local is the one the kernel derives from that
MAC, the same on both leaves. h2 is behind leaf2.

- source unique: every node is a router of its own. A node that stops, by
  configuration or with zebra, says so, and hosts drop it at once.
- source anycast: the set named, of several. With redundancy-mode
  external-vrrp only the node that has the addresses sends.
- link-local auto: the device's own link-local is the source.
- The unique set as the source when it lives on a macvlan.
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
    LEAVES,
    config,
    ROOT,
    VLL,
    VMAC6,
    add_macvlan,
    add_svi,
    addr,
    any_mac,
    base_dataplane,
    check_vteps,
    edit_ok,
    eui64_ll,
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
from irb_ra_common import (
    check_ra_oper,
    check_route,
    check_routers,
    check_ra_sent,
    check_ra_sent_to_all,
    ra_sent,
    ra_sent_to_all,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

H1DEV = "h1-eth0"
H2DEV = "h2-eth0"
FAST = {"max-interval": 4, "min-interval": 3}
# a router hosts keep for 2.5 hours unless it tells them to drop it
LASTING = {"max-interval": 4, "min-interval": 3, "router-lifetime": 9000}
# the same with a preference and a route through it that never runs out
ROUTE = "2001:db8:f00::/48"
ROUTE2 = "2001:db8:f01::/48"
UNIQUE = dict(
    LASTING,
    **{
        "source": {"unique": [None]},
        "router-preference": "high",
        "route": [{"prefix": ROUTE, "lifetime": "infinite"}],
    }
)
VMAC6B = "00:00:5e:00:02:02"
VLLB = "fe80::2"
PREFIX100 = "2001:db8:100::/64"
PREFIX200 = "2001:db8:200::/64"


def kernel_ll(leaf):
    "The link-local the kernel gave vlan100 on a leaf, from its unique MAC."
    return eui64_ll(unique_mac(leaf, 100))


def svi200(leaf, kernel_link_local=True):
    """vlan200 with the shared MAC and the anycast addresses. Its
    link-local is the kernel's, or the same address added by hand: once
    the leaves see each other the kernel's duplicate address detection
    would find the other leaf's."""
    svi = add_svi(leaf, 200, any_mac(200), addrgen=kernel_link_local)
    if not kernel_link_local:
        addr(leaf, svi, eui64_ll(any_mac(200)) + "/64")
    addr(leaf, svi, vip(200) + "/24")
    addr(leaf, svi, vip6(200) + "/64")
    local_fdb(leaf, any_mac(200), 200)


def gw100v6(leaf):
    add_macvlan(leaf, "gw100v6", "vlan100", VMAC6)
    addr(leaf, "gw100v6", VLL + "/64")
    addr(leaf, "gw100v6", vip6(100) + "/128")


def dataplane(leaf):
    base_dataplane(leaf)
    mode2_devices(leaf, 100)
    addr(leaf, "vlan100", unique_ip6(leaf.name, 100) + "/64")
    gw100v6(leaf)
    add_macvlan(leaf, "gw100b", "vlan100", VMAC6B)
    addr(leaf, "gw100b", VLLB + "/64")
    local_fdb(leaf, VMAC6, 100)
    local_fdb(leaf, VMAC6B, 100)
    svi200(leaf)
    leaf.cmd_raises("bridge link set dev vxlan0 neigh_suppress on")
    host_ports(leaf)


def irb100(leaf, ra, second_set=False, external=False, unique_link_local=None, ll=VLL):
    "ll: the link-local of anycast set gw, None for auto."
    gw = {"name": "gw", "ipv4": [vip(100)], "ipv6": {"address": [vip6(100)]}}
    if ll:
        gw["ipv6"]["link-local"] = ll
    if external:
        gw["redundancy-mode"] = "external-vrrp"
    node = {
        "dataplane": {"linux": {"unique-on-interface": "svi"}},
        "advertise-router-flag": "enable",
        "unique": {
            "ipv4": {"address": [unique_ip(leaf, 100) + "/24"]},
            "ipv6": {"address": [unique_ip6(leaf, 100) + "/64"]},
        },
        "anycast": [gw],
    }
    if unique_link_local:
        node["unique"]["ipv6"]["link-local"] = unique_link_local
    if second_set:
        node["anycast"].append(
            {"name": "gw2", "mac": VMAC6B, "ipv6": {"link-local": VLLB}}
        )
    if ra is not None:
        node["router-advertisement"] = ra
    return node


def irb200(ra, unique=None):
    node = {
        "unsolicited-neighbor-learning": "enable",
        "advertise-router-flag": "enable",
        "anycast": [
            {
                "name": "gw",
                "mac": any_mac(200),
                "ipv4": [vip(200)],
                "ipv6": {"address": [vip6(200)]},
            }
        ],
    }
    if unique:
        node["unique"] = unique
    if ra is not None:
        node["router-advertisement"] = ra
    return node


def with_source(ra, source):
    "ra with its source: 'unique' or the name of an anycast set."
    ra = dict(ra)
    ra["source"] = {"unique": [None]} if source == "unique" else {"anycast": source}
    return ra


def apply(leaf, ra100, ra200=None, unique200=None, **kwargs):
    "The whole configuration of a leaf in one commit."
    edit_ok(
        leaf,
        "replace",
        ROOT,
        services(
            vpls(100, irb100(leaf.name, ra100, **kwargs)),
            vpls(200, irb200(ra200, unique200)),
        ),
    )


def wait_sent(leaf, more, vni=100):
    expect(check_ra_sent, leaf, vni, ra_sent(leaf, vni) + more, count=60)


def wait_sent_to_all(leaf, more, vni=100):
    "Wait until the leaf sent more further advertisements to all nodes."
    expect(check_ra_sent_to_all, leaf, vni, ra_sent_to_all(leaf, vni) + more, count=60)


def svi_back(leaf):
    "leaf's vlan100 is up again, with its unique address."
    leaf.cmd_raises("ip link set vlan100 up")
    leaf.cmd_raises(
        "ip addr replace %s/64 dev vlan100 nodad" % unique_ip6(leaf.name, 100)
    )


def stop_zebra(leaf):
    "Stop zebra the orderly way (SIGTERM) and wait until it is gone."
    pid = leaf.cmd_raises("cat /var/run/frr/zebra.pid").strip()
    leaf.cmd_raises("kill -TERM %s" % pid)

    def gone():
        return None if leaf.run("kill -0 %s 2>&1" % pid).strip() else "zebra still runs"

    expect(gone, count=60)


def ping6(host, target):
    out = host.run("ping -6 -c 1 -W 1 %s" % target)
    return None if " 0% packet loss" in out else out


def routers(*leaves):
    "The unique routers of leaves as h1 knows them: link-local to MAC."
    return {kernel_ll(n): unique_mac(n, 100) for n in leaves}


def onlink(prefix):
    "A prefix of the list that is on-link only, for ever."
    return {"prefix": prefix, "autonomous": "disable", "valid-lifetime": "infinite"}


def names(ras, *prefixes):
    "The advertisements that name one of the prefixes, in whatever way."
    return [
        r for r in ras if [x for x in r["prefixes"] + r["routes"] if x[0] in prefixes]
    ]


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(mod, dataplane)
    for host, dev in (("h1", H1DEV), ("h2", H2DEV)):
        for knob in ("accept_ra=2", "autoconf=1", "accept_ra_rt_info_max_plen=64"):
            tgen.gears[host].cmd_raises("sysctl -w net.ipv6.conf.%s.%s" % (dev, knob))


def teardown_module(_mod):
    get_topogen().stop_topology()


def setup_module_unique(mod):
    """setup_module(), and both leaves send their own router
    advertisements (source unique, UNIQUE) and h1 has both routers and
    the advertised route through each: the state that
    test_unique_source_one_router_per_node leaves and the tests after it
    start from. A module of such tests uses this as its setup_module."""
    setup_module(mod)
    tgen = get_topogen()
    h1 = tgen.gears["h1"]
    for name in LEAVES:
        apply(tgen.gears[name], dict(UNIQUE))
    for name in LEAVES:
        expect(check_ra_oper, tgen.gears[name], 100, "sending", oper_device="vlan100")
    expect(check_routers, h1, H1DEV, routers(*LEAVES), count=40)
    expect(check_route, h1, H1DEV, ROUTE, routers(*LEAVES))


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def test_evpn_convergence():
    "Both leaves see each other as remote VTEP on both VNIs."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


ND = "no ipv6 nd suppress-ra\nipv6 nd ra-interval 3\nipv6 nd ra-lifetime %d\n"
ND_OFF = "ipv6 nd suppress-ra\nno ipv6 nd ra-lifetime\nno ipv6 nd ra-interval\n"


def nd(leaf, dev, lifetime, vrf="t10"):
    "Switch 'ipv6 nd' advertisements of an interface on, or off with None."
    where = "interface %s vrf %s" % (dev, vrf) if vrf else "interface %s" % dev
    config(
        leaf,
        "configure terminal\n%s\n" % where + (ND % lifetime if lifetime else ND_OFF),
    )


def nd_sent(leaf, dev):
    "How many advertisements the interface's own 'ipv6 nd' has sent."
    return leaf.vtysh_cmd("show interface %s json" % dev, isjson=True)[dev].get(
        "ndRouterAdvertisementsSent", 0
    )


def router_lifetimes(host, dev, gateway):
    "What is left of the lifetime of the host's default routes through gateway."
    out = json.loads(host.cmd_raises("ip -6 -j route show default dev %s" % dev))
    return [r.get("expires") for r in out if r.get("gateway") == gateway]


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
