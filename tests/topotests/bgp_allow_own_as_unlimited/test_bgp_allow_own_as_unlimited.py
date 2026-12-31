#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
allow-own-as unlimited at both ends of an eBGP session: no end refuses a route that
goes to and fro between the two. A neighbor with it is not told the routes that came
from it.

  r4 (65004) --- r2 (65002) --- r1 (65001) --- r3 (65003)

r4 has a prefix of each unicast family in vrf default, and one of each in WHITE,
which sends them by VPN and by EVPN. What r1 tells r2 is seen at r2: a router
refuses an EVPN route with its own next hop, so r4 would not show it. r1 has the same settings for both neighbors, in
one group, so that they share an update group where nothing keeps them apart.
r1 and r2 leave the next hop of a VPN route as it is: they have no label for it.
Every test sets allow-own-as of all neighbors itself, none depends on another.
"""

import ipaddress
import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edits_ok, vrf_xpath
from lib.policy_statements import statement, written
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

ADDRESS = {"r%d" % n: "10.0.0.%d" % n for n in range(1, 5)}
NEIGHBORS = {"r1": ("r2", "r3"), "r2": ("r1", "r4"), "r3": ("r1",), "r4": ("r2",)}
L3VNI = 4001
# where r4 has the prefix of a family, its unicast family there, and the prefix
ORIGIN = {
    "ipv4-unicast": ("default", "ipv4", "192.0.2.0/24"),
    "ipv6-unicast": ("default", "ipv6", "2001:db8:1::/48"),
    "ipv4-vpn": ("WHITE", "ipv4", "198.51.100.0/24"),
    "ipv6-vpn": ("WHITE", "ipv6", "2001:db8:2::/48"),
    "l2vpn-evpn": ("WHITE", "ipv4", "198.51.100.0/24"),
}
FAMILIES = pytest.mark.parametrize("family", list(ORIGIN))


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    for name in ADDRESS:
        switch.add_link(tgen.add_router(name))


def setup_module(mod):
    if not topotest.platform_has_vrf() or not topotest.platform_has_evpn():
        pytest.skip("platform does not support VRF or EVPN")
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.cmd_raises("echo 100000 > /proc/sys/net/mpls/platform_labels")
        router.cmd_raises("echo 1 > /proc/sys/net/mpls/conf/%s-eth0/input" % name)
        router.load_frr_config(extra_daemons=[("bgpd", "--model")])
    for command in (
        "ip link add WHITE type vrf table 1001",
        "ip link set WHITE up",
        "ip link add br{0} type bridge",
        "ip link set br{0} master WHITE",
        "ip link add vxlan{0} type vxlan id {0} dstport 4789 local {1} nolearning",
        "ip link set vxlan{0} master br{0} addrgenmode none",
        "bridge link set dev vxlan{0} learning off",
        "ip link set br{0} up",
        "ip link set vxlan{0} up",
    ):
        tgen.gears["r4"].cmd_raises(command.format(L3VNI, ADDRESS["r4"]))
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


# what a policy allows beside allow-own-as 0
POLICIES = {"ANY": "unlimited", "THREE": 3}


def allow(router, value, group=False):
    """allow-own-as of router in every family, at all its neighbors or at the group
    of r1. None: unset. The name of one of POLICIES: that policy beside the number 0."""
    bgp = vrf_xpath("default", "/frr-bgp:bgp")
    neighbors = [
        "%s/neighbor[address='%s']" % (bgp, ADDRESS[other])
        for other in NEIGHBORS[router]
    ]
    groups = [bgp + "/group[name='SPOKES']"] if router == "r1" else []
    edits = [
        ("remove", "%s/address-family/%s/%s" % (holder, family, leaf), None)
        for holder in neighbors + groups
        for family in ORIGIN
        for leaf in ("allow-own-as-policy", "allow-own-as")
    ]
    leaves = {"allow-own-as": value}
    if value in POLICIES:
        leaves = {"allow-own-as": 0, "allow-own-as-policy": [value]}
        allows = {"allow-own-as": {"occurrences": POLICIES[value]}}
        edits.append(written(statement(value, default=allows)))
    if value is not None:
        edits += [
            (
                "merge",
                "%s/address-family/%s" % (holder, family),
                {"frr-bgp:" + family: leaves},
            )
            for holder in (groups if group else neighbors)
            for family in ORIGIN
        ]
    edits_ok(get_topogen().gears[router], edits)


def originate(family, there):
    vrf, unicast, prefix = ORIGIN[family]
    parent = vrf_xpath(vrf, "/frr-bgp:bgp/address-family/%s-unicast" % unicast)
    if there:
        edit = (
            "merge",
            parent,
            {"frr-bgp:%s-unicast" % unicast: {"network": [{"prefix": prefix}]}},
        )
    else:
        edit = ("remove", "%s/network[prefix='%s']" % (parent, prefix), None)
    edits_ok(get_topogen().gears["r4"], [edit])


def rows(shown, prefix):
    "The paths of prefix, at whatever depth a show command has them."
    if isinstance(shown, list):
        for entry in shown:
            yield from rows(entry, prefix)
        return
    if not isinstance(shown, dict):
        return
    if "peerId" in shown:
        if "ip" not in shown or prefix == str(
            ipaddress.ip_network("%s/%d" % (shown["ip"], shown["ipLen"]))
        ):
            yield shown
        return
    for key, entry in shown.items():
        if "/" not in key or key == prefix:
            yield from rows(entry, prefix)


def senders(router, family):
    "The routers that router has the prefix of family from, itself among them."
    command = {
        "ipv4-unicast": "ipv4 unicast",
        "ipv6-unicast": "ipv6 unicast",
        "ipv4-vpn": "ipv4 vpn",
        "ipv6-vpn": "ipv6 vpn",
        "l2vpn-evpn": "l2vpn evpn route type prefix",
    }[family]
    out = (
        get_topogen().gears[router].vtysh_cmd("show bgp %s json" % command, isjson=True)
    )
    names = {address: name for name, address in ADDRESS.items()}
    return sorted(
        {names.get(row["peerId"], router) for row in rows(out, ORIGIN[family][2])}
    )


def expect(family, wanted, seconds=20):
    "wanted within seconds, by this clock, and still a second later."
    end = time.monotonic() + seconds
    while True:
        found = {router: senders(router, family) for router in wanted}
        if found == wanted:
            break
        assert time.monotonic() < end, "%s: %s instead of %s" % (family, found, wanted)
        topotest.sleep(0.5, "for the routes of %s" % family)
    topotest.sleep(1, "for a route that comes later")
    found = {router: senders(router, family) for router in wanted}
    assert found == wanted, "%s: %s instead of %s" % (family, found, wanted)


def established():
    "How often each session of r1 came up."
    out = get_topogen().gears["r1"].vtysh_cmd("show bgp neighbors json", isjson=True)
    return {
        address: out[address]["connectionsEstablished"]
        for address in (ADDRESS["r2"], ADDRESS["r3"])
    }


NOWHERE = {router: [] for router in ADDRESS}
# r1 tells r2 the route that it has from r2, or it does not. r3 has it from r1
TOLD = {"r2": ["r1", "r4"], "r3": ["r1"]}
NOT_TOLD = {"r2": ["r4"], "r3": ["r1"]}


@pytest.fixture(autouse=True)
def fixture_nothing_there():
    "No route of a case is left to the next one."
    for router in ADDRESS:
        allow(router, None)
    for family in ORIGIN:
        originate(family, False)
    for family in ORIGIN:
        expect(family, NOWHERE, 60)


@FAMILIES
def test_unset(family):
    originate(family, True)
    # r1 sends it back, and r2 refuses it
    expect(family, NOT_TOLD)
    originate(family, False)
    expect(family, NOWHERE)


@FAMILIES
@pytest.mark.parametrize("value", ["unlimited", "ANY"], ids=["leaf", "policy"])
def test_unlimited_at_both_ends(family, value):
    "A route that is withdrawn goes, on every router."
    for router in ADDRESS:
        allow(router, value)
    originate(family, True)
    expect(family, {"r3": ["r1"]})
    originate(family, False)
    expect(family, NOWHERE)


@FAMILIES
@pytest.mark.parametrize("value", ["unlimited", "ANY"], ids=["leaf", "policy"])
def test_unlimited_is_not_told_back(family, value):
    "r1 tells r3 the route, and not r2, where it is from."
    allow("r1", value)
    allow("r2", "unlimited")
    originate(family, True)
    expect(family, NOT_TOLD)


@FAMILIES
@pytest.mark.parametrize("value", [3, "THREE"], ids=["leaf", "policy"])
def test_number_at_both_ends(family, value):
    "It is told back, and the number ends the round."
    for router in ADDRESS:
        allow(router, value)
    originate(family, True)
    expect(family, TOLD)
    originate(family, False)
    expect(family, NOWHERE)


@FAMILIES
def test_unlimited_at_one_end(family):
    "r2 takes its AS in any number, r1 tells it the route and does not take its own."
    allow("r2", "unlimited")
    originate(family, True)
    expect(family, TOLD)
    originate(family, False)
    expect(family, NOWHERE)


@FAMILIES
@pytest.mark.parametrize("group", [False, True], ids=["neighbor", "group"])
def test_change_on_a_session_that_is_up(family, group):
    "The withdrawal goes out with unlimited, and the route again without it."
    allow("r2", "unlimited")
    originate(family, True)
    expect(family, TOLD)
    sessions = established()
    allow("r1", "unlimited", group)
    expect(family, NOT_TOLD)
    get_topogen().gears["r1"].vtysh_cmd("clear bgp * soft out")
    expect(family, NOT_TOLD)
    allow("r1", 3, group)
    expect(family, TOLD)
    allow("r1", "unlimited", group)
    expect(family, NOT_TOLD)
    allow("r1", None)
    expect(family, TOLD)
    allow("r1", "ANY", group)
    expect(family, NOT_TOLD)
    allow("r1", "THREE", group)
    expect(family, TOLD)
    assert established() == sessions


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
