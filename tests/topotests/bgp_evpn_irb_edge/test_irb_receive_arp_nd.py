#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The ARP/ND extended community (RFC 9047) on received MAC/IP routes: the
router flag zebra gives the remote neighbor, which the bridge's ND
suppression puts into its answers.

Layout and injector as in irb_receive_common.py: ExaBGP 6 at 10.20.1.9 in
the spine's namespace, an iBGP neighbor of leaf2 only, sends hand-built
routes. Every route here is a dynamic MAC/IP route for an IPv6 address in
bridge domain 100 with a MAC of no device.

What RFC 9047 3.2 asks for:
- With the community: R from it (O is not used on Linux, the bridge's ND
  suppression answers with O 1 always).
- Without: the default R, an administrative choice
  (evpn/arp-nd-community/default-router-flag, host when unset). A route
  with the Default Gateway community and no ARP/ND community is a router
  (RFC 7432 7.8 names it a gateway), whatever the default.
- Several: only the first one on the list counts, and the rest is not
  propagated.

RFC 9135 8.1 gives the Router's MAC community the same rule: of several
the first on the list is processed, the others are not stored or
propagated.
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
    check_oper_setting,
    check_vteps,
    edit_ok,
    effective,
    expect,
    set_levels,
    start,
    std_services,
    zebra_neigh,
)
from irb_receive_common import (
    EXABGP6,
    INJ_IP,
    INJ_RD,
    check_neigh,
    dataplane,
    inject,
    route,
    stop_injector,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    ),
]

R = 0x01
O = 0x02
I = 0x08

# (name, MAC, IPv6, ARP/ND flags octets in wire order, Default Gateway
# community, router flag zebra must give the neighbor). No two cases carry
# the same set of communities: ExaBGP sends routes whose attributes read
# the same, communities sorted, in one UPDATE with the order of one of
# them (AttributeCollection.index()).
CASES = [
    ("none", "02:aa:00:00:01:01", "2001:db8:100::101", [], False, False),
    ("router", "02:aa:00:00:01:02", "2001:db8:100::102", [R | O], False, True),
    ("host", "02:aa:00:00:01:03", "2001:db8:100::103", [O], False, False),
    ("gateway", "02:aa:00:00:01:04", "2001:db8:100::104", [], True, True),
    ("gateway-host", "02:aa:00:00:01:05", "2001:db8:100::105", [O], True, False),
    ("router-first", "02:aa:00:00:01:06", "2001:db8:100::106", [R | O, O], False, True),
    (
        "host-first",
        "02:aa:00:00:01:07",
        "2001:db8:100::107",
        [O, R | O | I],
        False,
        False,
    ),
    ("two-routers", "02:aa:00:00:01:08", "2001:db8:100::108", [R | O, R], False, True),
]


# a route for an IPv4 address without any community: no router flag,
# whatever the default (an IPv4 binding has no R, RFC 9047 3.1)
V4_CASE = ("v4-none", "02:aa:00:00:01:0a", "10.0.100.110", [], False, False)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    if not os.path.exists(EXABGP6):
        pytest.skip("ExaBGP 6 is not installed in /opt/exabgp6")
    tgen = start(mod, dataplane)
    tgen.gears["spine"].cmd_raises("ip addr add %s/24 dev spine-eth0" % INJ_IP)


def teardown_module(_mod):
    stop_injector()
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def case_route(case):
    _, mac, ip, nds, gw, _ = case
    r = route(mac, ip, static=False, default_gateway=gw)
    r["arp_nd"] = nds
    return r


def check_kernel_router(leaf, dev, ip, router):
    """The kernel's neighbor ip on dev exists, with NTF_ROUTER exactly when
    router."""
    out = leaf.cmd_raises("ip -j -6 neigh show dev %s" % dev)
    have = [n for n in json.loads(out or "[]") if n.get("dst") == ip]
    if not have:
        return "%s %s: no neighbor %s" % (leaf.name, dev, ip)
    if ("router" in have[0]) != router:
        return "%s %s: neighbor %s router %s, expected %s: %s" % (
            leaf.name,
            dev,
            ip,
            "router" in have[0],
            router,
            have[0],
        )
    return None


def bgp_path_ecs(leaf, rd, ip):
    "The extended community string of leaf's path of the route with ip."
    out = leaf.vtysh_cmd("show bgp l2vpn evpn route rd %s json" % rd, isjson=True)
    table = out.get(rd, out)
    for prefix, r in table.items():
        if not isinstance(r, dict) or "[%s]" % ip not in prefix:
            continue
        for path in r.get("paths", []):
            path = path[0] if isinstance(path, list) else path
            return path.get("extendedCommunity", {}).get("string", "")
    return None


def check_one_arp_nd(leaf, rd, ip):
    "leaf keeps one ARP/ND community of the route with ip."
    ecs = bgp_path_ecs(leaf, rd, ip)
    if ecs is None:
        return "%s: no path for %s under %s" % (leaf.name, ip, rd)
    if ecs.count("ND:") != 1:
        return "%s: %s carries %d ARP/ND communities: %s" % (
            leaf.name,
            ip,
            ecs.count("ND:"),
            ecs,
        )
    return None


#
# tests
#


def test_evpn_convergence():
    "Both leaves see each other as remote VTEP and take the standard sets."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)
    for name in ("leaf1", "leaf2"):
        edit_ok(tgen.gears[name], "merge", ROOT, std_services(name))


def test_routes_received():
    """Every case's route installs a remote neighbor on leaf2. Precondition
    of the tests below, the same on any router flag rule."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    inject(tgen, [case_route(c) for c in CASES + [V4_CASE]])
    for _, _, ip, _, _, _ in CASES + [V4_CASE]:
        expect(check_neigh, leaf2, 100, ip, "remote")


def check_cases(*names):
    "The kernel's router flag of each named case on vlan100 of leaf2."
    leaf2 = get_topogen().gears["leaf2"]
    for name, _, ip, _, _, router in CASES:
        if name in names:
            expect(check_kernel_router, leaf2, "vlan100", ip, router)


def test_without_community():
    """Without an ARP/ND community the neighbor gets the default R, host:
    no router flag. With the Default Gateway community instead it is a
    router."""
    _tgen()
    check_cases("none", "gateway")


def test_with_community():
    "With one ARP/ND community the neighbor gets its R (RFC 9047 3.2)."
    _tgen()
    check_cases("router", "host")


def test_community_over_default_gateway():
    """A route with the Default Gateway community and an ARP/ND community
    with R 0 is a host: the community's R counts (RFC 9047 3.2)."""
    _tgen()
    check_cases("gateway-host")


def test_first_community_counts():
    """Of two ARP/ND communities the first on the wire counts, whatever
    order the values sort in (RFC 9047 3.2)."""
    _tgen()
    check_cases("router-first", "host-first", "two-routers")


def check_zebra_router(leaf, vni, ip, router, community):
    """show evpn arp-cache json of ip: routerFlag is router and
    arpNdCommunity says whether the peer's route carried one."""
    n = zebra_neigh(leaf, vni, ip)
    if (
        not n
        or n.get("routerFlag") is not router
        or n.get("arpNdCommunity") is not community
    ):
        return "%s vni %d %s: %s, expected routerFlag %s arpNdCommunity %s" % (
            leaf.name,
            vni,
            ip,
            n,
            router,
            community,
        )
    return None


# (global, domain, bridge domain) states of
# evpn/arp-nd-community/default-router-flag, each value at each level, the
# value in use turning over between consecutive states
ND_DEFAULT_STATES = [
    ("router", None, None),
    ("router", "host", None),
    ("host", "router", None),
    ("host", "router", "host"),
    (None, "host", "router"),
    ("router", None, "host"),
    (None, None, "router"),
    (None, None, None),
]


def test_default_router_flag():
    """default-router-flag at the node, the domain and the bridge domain:
    the most specific level that sets it decides the R of the route
    without any community ("none"), in the kernel and in zebra's
    routerFlag, and every change applies in place, both ways. The routes
    with an ARP/ND community keep its R, the route with only the Default
    Gateway community stays a router, the IPv4 route never is one.
    oper-default-router-flag and its origin of bd100 and of bd200 (no
    bridge domain value) say the value in use and its level."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    path = "arp-nd-community/default-router-flag"
    for glob, domain, bridge in ND_DEFAULT_STATES:
        values = {"global": glob, "domain": domain, "bridge-domain": bridge}
        set_levels(leaf2, path, values)
        v100 = effective(values, default="host")
        v200 = effective(values, ("global", "domain"), default="host")
        for vni, (value, origin) in ((100, v100), (200, v200)):
            expect(
                check_oper_setting,
                leaf2,
                vni,
                "arp-nd-community",
                "oper-default-router-flag",
                value,
                "default-router-flag-origin",
                origin,
                count=15,
            )
        default = v100[0] == "router"
        for name, _, ip, nds, _, router in CASES + [V4_CASE]:
            if name == "none":
                router = default
            if ":" in ip:
                expect(check_kernel_router, leaf2, "vlan100", ip, router)
            expect(check_zebra_router, leaf2, 100, ip, router, bool(nds))


# a route with two Router's MACs, the first on the wire sorting after the
# second
RMAC_ROUTE = ("02:aa:00:00:01:09", "2001:db8:100::109")
RMACS = ("02:aa:00:00:0f:02", "02:aa:00:00:0f:01")


def check_one_rmac(leaf, rd, ip, rmac):
    "leaf keeps one Router's MAC community of the route with ip, rmac."
    ecs = bgp_path_ecs(leaf, rd, ip)
    if ecs is None:
        return "%s: no path for %s under %s" % (leaf.name, ip, rd)
    rmacs = [e[len("Rmac:") :] for e in ecs.split() if e.startswith("Rmac:")]
    if rmacs != [rmac]:
        return "%s: %s carries Router's MACs %s, expected [%s]: %s" % (
            leaf.name,
            ip,
            rmacs,
            rmac,
            ecs,
        )
    return None


def test_only_first_community_kept():
    """leaf2 keeps the first ARP/ND community of a route that came with
    two, so a route it passes on carries one (RFC 9047 3.2 MUST NOT
    propagate the rest)."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    for _, _, ip, nds, _, _ in CASES:
        if len(nds) > 1:
            expect(check_one_arp_nd, leaf2, INJ_RD % 100, ip)


def test_only_first_router_mac_kept():
    """leaf2 keeps the first Router's MAC community of a route that came
    with two, though it sorts after the second (RFC 9135 8.1), so the
    route it passes on carries that one."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac, ip = RMAC_ROUTE
    r = route(mac, ip, static=False)
    r["rmacs"] = list(RMACS)
    inject(tgen, [r])
    expect(check_one_rmac, leaf2, INJ_RD % 100, ip, RMACS[0])
    stop_injector()
