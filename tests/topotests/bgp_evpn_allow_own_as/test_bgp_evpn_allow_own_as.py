#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
allow-own-as of an EVPN neighbor and the tenants that import its routes from
another tenant: the setting in EVPN decides, on receipt and in each tenant that
has the AS of the fabric. A tenant with another AS takes no route with its AS in
the path, whatever the setting is.

r1 (AS 65000) and r2 (AS 65200) are VTEPs with the L3VNI 4001. r2 advertises
the networks of its tenant WHITE as EVPN IP prefix routes. r1 has them in its
tenant RED, which exports them to the VPN table. BLUE and GREEN import them from
there. RED and BLUE have the AS of the fabric, 65000, GREEN has its own, 65001.
The AS paths, behind the AS of r2, in IPv4 and in IPv6:

    CLEAN      no other AS        ORIGIN          65000
    TRANSIT    65000 65300        GREENS          65001
    TWICE      65000 65000        GREENS_TRANSIT  65001 65300
    BOTH       65000 65001 65000
    PREPENDED  no other AS, the import policy of r1 puts 65000 in front (IPv4)

Every test sets all settings of the neighbor itself, none depends on another.

r2 announces graceful restart: r1 keeps its routes while bgpd of r2 is away.
"""

import ipaddress
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.mgmt_edit import edits_ok, vrf_xpath
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

L3VNI = 4001
VTEP = {"r1": "192.0.2.1", "r2": "192.0.2.2"}
VRFS = {
    "r1": {"RED": 1001, "BLUE": 1002, "GREEN": 1003},
    "r2": {"WHITE": 1004},
}
# the tenant with the L3VNI
OWNER = {"r1": "RED", "r2": "WHITE"}

BGP = vrf_xpath("default", "/frr-bgp:bgp")
NEIGHBOR = BGP + "/neighbor[address='%s']" % VTEP["r2"]
GROUP = BGP + "/group[name='PEERS']"
EVPN = "l2vpn-evpn"
OTHERS = ("ipv4-unicast", "ipv6-unicast", "ipv4-vpn", "ipv6-vpn")
LEAVES = ("allow-own-as", "allow-own-as-policy", "allow-own-as-only-consecutive")


class Routes:
    "The routes of r2 of one address family."

    def __init__(self, family, prefix):
        self.family = family
        (
            self.CLEAN,
            self.ORIGIN,
            self.TRANSIT,
            self.GREENS,
            self.PREPENDED,
            self.TWICE,
            self.GREENS_TRANSIT,
            self.BOTH,
        ) = [prefix % number for number in (1, 2, 3, 5, 6, 7, 8, 9)]


V4 = Routes("ipv4", "10.%d.0.0/24")
V6 = Routes("ipv6", "2001:db8:%d::/48")
FAMILIES = pytest.mark.parametrize("routes", [V4, V6], ids=["ipv4", "ipv6"])


def allow(value=None, gate=None, run=None, group=False, others=None):
    """allow-own-as, allow-own-as-policy (gate) and allow-own-as-only-consecutive
    (run) of r2 in EVPN, at the neighbor or at its group. others: allow-own-as in
    the unicast and the VPN families. None: unset."""
    edits = [
        ("remove", "%s/address-family/%s/%s" % (holder, family, leaf), None)
        for holder in (NEIGHBOR, GROUP)
        for family in (EVPN,) + OTHERS
        for leaf in LEAVES
    ]
    values = (value, gate and [gate], run)
    leaves = {k: v for k, v in zip(LEAVES, values) if v is not None}
    holder = GROUP if group else NEIGHBOR
    if leaves:
        edits.append(
            ("merge", holder + "/address-family/" + EVPN, {"frr-bgp:" + EVPN: leaves})
        )
    if others is not None:
        for family in OTHERS:
            edits.append(
                (
                    "merge",
                    holder + "/address-family/" + family,
                    {"frr-bgp:" + family: {"allow-own-as": others}},
                )
            )
    edits_ok(get_topogen().gears["r1"], edits)


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    if not topotest.platform_has_vrf() or not topotest.platform_has_evpn():
        pytest.skip("platform does not support VRF or EVPN")
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name, vrfs in VRFS.items():
        router = tgen.gears[name]
        router.cmd_raises("sysctl -w net.ipv4.ip_forward=1")
        router.cmd_raises("sysctl -w net.ipv6.conf.all.forwarding=1")
        for vrf, table in vrfs.items():
            router.cmd_raises("ip link add %s type vrf table %d" % (vrf, table))
            router.cmd_raises("ip link set %s up" % vrf)
        for command in (
            "ip link add br{0} type bridge",
            "ip link set br{0} master {1}",
            "ip link add vxlan{0} type vxlan id {0} dstport 4789 local {2} nolearning",
            "ip link set vxlan{0} master br{0} addrgenmode none",
            "bridge link set dev vxlan{0} learning off",
            "ip link set br{0} up",
            "ip link set vxlan{0} up",
        ):
            router.cmd_raises(command.format(L3VNI, OWNER[name], VTEP[name]))
        router.load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def received():
    "The IP prefix routes that r1 has of r2: whether each is stale."
    out = (
        get_topogen()
        .gears["r1"]
        .vtysh_cmd("show bgp l2vpn evpn route type prefix json", isjson=True)
    )
    found = {}
    for rows in out.values():
        if not isinstance(rows, dict):
            continue
        for row in rows.values():
            if not isinstance(row, dict):
                continue
            for entry in row.get("paths", []):
                for path in entry if isinstance(entry, list) else [entry]:
                    if path.get("peerId") != VTEP["r2"]:
                        continue
                    prefix = "%s/%d" % (path["ip"], path["ipLen"])
                    found[str(ipaddress.ip_network(prefix))] = bool(path.get("stale"))
    return found


def tenant(vrf, family):
    "The routes of vrf and the AS paths of each."
    out = (
        get_topogen()
        .gears["r1"]
        .vtysh_cmd("show bgp vrf %s %s unicast json" % (vrf, family), isjson=True)
    )
    return {
        prefix: [path.get("path") for path in paths]
        for prefix, paths in out.get("routes", {}).items()
    }


def poll(check, count=30):
    _, result = topotest.run_and_expect(check, None, count=count, wait=1)
    assert result is None, result


def expect(where, have, there, absent):
    "have() has the routes of there and none of absent."

    def check():
        routes = have()
        missing = [p for p in there if p not in routes]
        wrong = [p for p in absent if p in routes]
        if not missing and not wrong:
            return None
        return "%s: missing %s, not expected %s, there is %s" % (
            where,
            missing,
            wrong,
            routes,
        )

    poll(check)


def expect_received(there=(), absent=()):
    expect("received", received, there, absent)


def expect_tenant(vrf, routes, there=(), absent=()):
    expect(vrf, lambda: tenant(vrf, routes.family), there, absent)


#
# whose setting it is
#


@FAMILIES
def test_unset(routes):
    "No tenant that imports a route has its own AS in it."
    allow()
    expect_received([routes.CLEAN, routes.GREENS], [routes.ORIGIN, routes.TRANSIT])
    expect_tenant("RED", routes, [routes.CLEAN, routes.GREENS], [routes.ORIGIN])
    expect_tenant("BLUE", routes, [routes.CLEAN, routes.GREENS], [routes.ORIGIN])
    expect_tenant("GREEN", routes, [routes.CLEAN], [routes.GREENS])


@FAMILIES
def test_number_in_evpn(routes):
    "It counts on receipt and in the tenants with the AS of the fabric."
    allow(1)
    want = [routes.CLEAN, routes.ORIGIN, routes.TRANSIT]
    greens = [routes.GREENS, routes.GREENS_TRANSIT]
    expect_received(want + greens, [routes.TWICE, routes.BOTH])
    for vrf in ("RED", "BLUE"):
        expect_tenant(vrf, routes, want + greens, [routes.TWICE, routes.BOTH])
    expect_tenant("GREEN", routes, want, greens + [routes.TWICE, routes.BOTH])


@FAMILIES
def test_number_in_the_other_families(routes):
    "One in unicast and in VPN says nothing, beside a number in EVPN and without."
    allow(others=3)
    expect_received([routes.CLEAN, routes.GREENS], [routes.ORIGIN])
    expect_tenant("GREEN", routes, [routes.CLEAN], [routes.GREENS])
    for number in (3, 0):
        allow(1, others=number)
        expect_received([routes.ORIGIN, routes.GREENS], [routes.TWICE])
        expect_tenant("GREEN", routes, [routes.CLEAN, routes.ORIGIN], [routes.GREENS])
        expect_tenant("BLUE", routes, [routes.CLEAN, routes.ORIGIN], [routes.TWICE])


@FAMILIES
def test_number_of_the_group(routes):
    "The neighbor has the one of its group."
    allow()
    expect_tenant("BLUE", routes, [routes.CLEAN], [routes.ORIGIN])
    allow(1, group=True)
    expect_received([routes.CLEAN, routes.ORIGIN])
    expect_tenant("BLUE", routes, [routes.CLEAN, routes.ORIGIN])
    expect_tenant("GREEN", routes, [routes.CLEAN], [routes.GREENS])
    allow()
    expect_tenant("BLUE", routes, [routes.CLEAN], [routes.ORIGIN])


#
# the other values
#


@FAMILIES
def test_origin(routes):
    "The tenant of the fabric accepts its AS where it is the origin, in any number."
    allow("origin")
    expect_received(
        [routes.CLEAN, routes.ORIGIN, routes.TWICE, routes.GREENS_TRANSIT],
        [routes.TRANSIT],
    )
    want = [routes.CLEAN, routes.ORIGIN, routes.TWICE]
    expect_tenant("BLUE", routes, want)
    expect_tenant("GREEN", routes, want, [routes.GREENS, routes.GREENS_TRANSIT])


@FAMILIES
def test_unlimited(routes):
    "In any number and anywhere."
    allow("unlimited")
    want = [routes.CLEAN, routes.ORIGIN, routes.TRANSIT, routes.TWICE]
    greens = [routes.GREENS, routes.GREENS_TRANSIT, routes.BOTH]
    expect_received(want + greens)
    expect_tenant("BLUE", routes, want + greens)
    expect_tenant("GREEN", routes, want, greens)


@FAMILIES
def test_only_consecutive(routes):
    "BOTH has 65000 twice and another AS between them. False is as unset."
    want = [routes.CLEAN, routes.ORIGIN, routes.TWICE]
    allow("unlimited", run=True)
    expect_received(want, [routes.BOTH])
    expect_tenant("BLUE", routes, want, [routes.BOTH])
    allow("unlimited", run=False)
    expect_received(want + [routes.BOTH])
    expect_tenant("BLUE", routes, want + [routes.BOTH])


@FAMILIES
def test_route_map_beside_it(routes):
    """What the policy said of a route on receipt holds for the tenants too: they take a
    route that it accepts as the setting says, also with origin, and of one that it
    rejects none that has their AS."""
    allow(1, gate="NONE")
    expect_received([routes.CLEAN, routes.GREENS], [routes.ORIGIN])
    expect_tenant("BLUE", routes, [routes.CLEAN], [routes.ORIGIN])
    allow(1, gate="ALL")
    expect_received([routes.CLEAN, routes.ORIGIN], [routes.TWICE])
    expect_tenant("BLUE", routes, [routes.CLEAN, routes.ORIGIN])
    allow("origin", gate="ALL")
    expect_received([routes.CLEAN, routes.GREENS, routes.ORIGIN], [routes.TRANSIT])
    expect_tenant("GREEN", routes, [routes.CLEAN, routes.ORIGIN], [routes.GREENS])
    expect_tenant("BLUE", routes, [routes.CLEAN, routes.GREENS, routes.ORIGIN])
    allow("origin", gate="NONE")
    expect_received([routes.CLEAN, routes.GREENS], [routes.ORIGIN])
    expect_tenant("BLUE", routes, [routes.CLEAN, routes.GREENS], [routes.ORIGIN])


#
# a change while the routes are there
#


@FAMILIES
def test_change_reaches_the_tenants(routes):
    """ORIGIN comes and goes with the number. GREENS is received with and without
    one, and GREEN takes it with none."""
    allow()
    expect_received([routes.CLEAN, routes.GREENS], [routes.ORIGIN])
    expect_tenant("GREEN", routes, [routes.CLEAN], [routes.GREENS])
    allow(1)
    expect_received([routes.ORIGIN])
    expect_tenant("BLUE", routes, [routes.CLEAN, routes.ORIGIN])
    expect_tenant("GREEN", routes, [routes.CLEAN, routes.ORIGIN], [routes.GREENS])
    allow()
    expect_received([routes.CLEAN, routes.GREENS], [routes.ORIGIN])
    expect_tenant("BLUE", routes, [routes.CLEAN], [routes.ORIGIN])
    expect_tenant("GREEN", routes, [routes.CLEAN], [routes.ORIGIN, routes.GREENS])


@FAMILIES
def test_change_that_receipt_answers_differently(routes):
    """From "origin" to 1: the AS of the fabric stands twice in TWICE, so receipt
    refuses it now. No tenant keeps it, also GREEN does not, whose AS is not in
    it, and a larger number brings it back."""
    allow("origin")
    expect_received([routes.CLEAN, routes.TWICE], [routes.TRANSIT])
    for vrf in ("BLUE", "GREEN"):
        expect_tenant(vrf, routes, [routes.CLEAN, routes.TWICE], [routes.TRANSIT])
    allow(1)
    expect_received([routes.CLEAN, routes.TRANSIT], [routes.TWICE])
    for vrf in ("BLUE", "GREEN"):
        expect_tenant(vrf, routes, [routes.CLEAN, routes.TRANSIT], [routes.TWICE])
    allow(2)
    expect_received([routes.CLEAN, routes.TWICE])
    for vrf in ("BLUE", "GREEN"):
        expect_tenant(vrf, routes, [routes.CLEAN, routes.TWICE])


def test_same_route_comes_again():
    """The import policy put 65000 into the path of PREPENDED, so the route as it
    is stored needs an allowance that the route as it is sent does not. When that
    goes, GREEN has the route again as soon as r2 has sent it again, though
    nothing in it changed."""
    want = [V4.CLEAN, V4.PREPENDED]
    allow(1)
    expect_received(want + [V4.ORIGIN])
    expect_tenant("GREEN", V4, want + [V4.ORIGIN])
    allow()
    # the answer to the route refresh takes ORIGIN away
    expect_received(want, [V4.ORIGIN])
    expect_tenant("GREEN", V4, want, [V4.ORIGIN])


#
# while the neighbor is away
#


def neighbor_goes():
    kill_router_daemons(get_topogen(), "r2", ["bgpd"], save_config=False)

    def check():
        routes = received()
        if all(routes.get(r.CLEAN) for r in (V4, V6)) and all(routes.values()):
            return None
        return "not stale: %s" % routes

    poll(check, count=60)


def neighbor_returns():
    start_router_daemons(get_topogen(), "r2", ["bgpd"])

    def check():
        routes = received()
        if all(routes.get(r.CLEAN) is False for r in (V4, V6)):
            return None
        return "still away: %s" % routes

    poll(check, count=120)


def test_change_while_the_neighbor_is_away():
    """The routes that r1 keeps are under the setting of now: a tenant gets those
    it allows and loses the others at once. One that receipt will refuse is in
    no tenant that imports it, also not in one that begins to import in the
    meantime."""
    families = (V4, V6)

    def imports(on):
        edits_ok(
            get_topogen().gears["r1"],
            [
                (
                    "merge",
                    vrf_xpath(
                        "GREEN",
                        "/frr-bgp:bgp/address-family/%s-unicast" % routes.family,
                    )
                    + "/vpn-leaking/import-from-vpn",
                    {"frr-bgp:import-from-vpn": on},
                )
                for routes in families
            ],
        )

    def tenants(there, absent=(), names=("BLUE", "GREEN")):
        for vrf in names:
            # the AS of GREEN
            never = ["GREENS", "GREENS_TRANSIT"] if vrf == "GREEN" else []
            for routes in families:
                expect_tenant(
                    vrf,
                    routes,
                    [getattr(routes, name) for name in there],
                    [getattr(routes, name) for name in list(absent) + never],
                )

    allow("origin")
    expect_received([r.TWICE for r in families] + [r.ORIGIN for r in families])
    tenants(["CLEAN", "TWICE", "ORIGIN"])
    try:
        neighbor_goes()
        allow(1)
        tenants(["CLEAN", "ORIGIN"], ["TWICE"])
        # it is kept, for the receipt to decide
        assert all(received().get(r.TWICE) for r in families), received()
        imports(False)
        tenants([], ["CLEAN"], ["GREEN"])
        imports(True)
        tenants(["CLEAN", "ORIGIN"], ["TWICE"])
        allow(2)
        tenants(["CLEAN", "ORIGIN", "TWICE"])
        allow()
        tenants(["CLEAN"], ["ORIGIN", "TWICE"])
        allow(1)
        tenants(["CLEAN", "ORIGIN"], ["TWICE"])
        assert all(received().values()), received()
    finally:
        neighbor_returns()
    expect_received([r.ORIGIN for r in families], [r.TWICE for r in families])
    tenants(["CLEAN", "ORIGIN"], ["TWICE"])


def test_same_route_comes_out_of_a_restart():
    """PREPENDED is held back while r2 is away, and GREEN has it again when r2
    returns and sends it as it was."""
    allow(1)
    expect_received([V4.CLEAN, V4.PREPENDED, V4.ORIGIN])
    expect_tenant("GREEN", V4, [V4.CLEAN, V4.PREPENDED])
    try:
        neighbor_goes()
        allow()
        expect_tenant("GREEN", V4, [V4.CLEAN], [V4.PREPENDED, V4.ORIGIN])
        assert all(received().values()), received()
    finally:
        neighbor_returns()
    expect_tenant("GREEN", V4, [V4.CLEAN, V4.PREPENDED], [V4.ORIGIN])


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
