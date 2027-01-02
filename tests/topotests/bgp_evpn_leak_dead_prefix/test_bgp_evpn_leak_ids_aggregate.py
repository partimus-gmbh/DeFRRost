#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Tenants with a domain id of D-PATH (RFC 10039) and an aggregate of routes that have
passed different domains: s of leaf1 has LANs of its own and those that leaked from t.
The aggregate says of no D-PATH that is true for all, so it goes to no other domain:
not into the fabric, not into t and not into the VPN. The router of a customer in s
gets it, which knows no D-PATH, and the routes beside it, also with summary-only.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.mgmt_edit import edits_ok, vrf_xpath
from bgp_evpn_leak_dead_prefix import customers, fabric

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

PAIR = "two-leaves-third"
FABRIC = customers.Customers((PAIR,), ids="all")
NUMBER = 100 + fabric.NUMBER[PAIR]
SUMMARY = {"ipv4": "10.%d.0.0/16" % NUMBER, "ipv6": "2001:db8:%d::/48" % NUMBER}


def setup_module(mod):
    if not topotest.platform_has_vrf() or not topotest.platform_has_evpn():
        pytest.skip("platform does not support VRF or EVPN")
    tgen = Topogen(FABRIC.build, mod.__name__)
    tgen.start_topology()
    FABRIC.start(tgen)


def teardown_module(_mod):
    get_topogen().stop_topology()


def routes(tgen, node, name, family):
    shown = fabric.show(tgen.gears[node], "bgp vrf %s %s unicast" % (name, family))
    return shown.get("routes", {})


@pytest.fixture(name="found", scope="module")
def fixture_found():
    tgen = get_topogen()
    FABRIC.settled(tgen)
    path = "/frr-bgp:bgp/address-family/%s-unicast"
    edits_ok(
        tgen.gears["leaf1"],
        [
            (
                "merge",
                vrf_xpath(fabric.vrf(PAIR, "s"), path % family),
                {
                    "frr-bgp:%s-unicast"
                    % family: {
                        "aggregate": [{"prefix": SUMMARY[family], "summary-only": True}]
                    }
                },
            )
            for family in fabric.FAMILIES
        ],
    )
    router = customers.router(PAIR, "s")

    def customer_has():
        return all(
            SUMMARY[family] in routes(tgen, customers.CUSTOMER, router, family)
            for family in fabric.FAMILIES
        )

    _, there = topotest.run_and_expect(customer_has, True, count=60, wait=1)
    assert there, "the router of the customer never got the aggregate"
    assert fabric.quiet(tgen, FABRIC), "updates go on"
    return {
        (node, side, family): routes(tgen, node, name, family)
        for family in fabric.FAMILIES
        for node, side, name in [(customers.CUSTOMER, "s", router)]
        + [
            (leaf, side, fabric.vrf(PAIR, side))
            for leaf in ("leaf1", "leaf2", "leaf3")
            for side in "st"
        ]
    }


@pytest.mark.parametrize("family", fabric.FAMILIES)
def test_the_customer_gets_it_beside_its_routes(found, family):
    has = found[(customers.CUSTOMER, "s", family)]
    lans = {
        prefix
        for prefix in found[("leaf1", "s", family)]
        if prefix != SUMMARY[family] and prefix.startswith(SUMMARY[family][:7])
    }
    assert SUMMARY[family] in has
    assert lans and lans <= set(has)


@pytest.mark.parametrize("family", fabric.FAMILIES)
def test_it_goes_to_no_other_domain(found, family):
    having = {
        place[:2]
        for place, has in found.items()
        if place[2] == family and SUMMARY[family] in has
    }
    assert having == {("leaf1", "s"), (customers.CUSTOMER, "s")}


@pytest.mark.parametrize("family", fabric.FAMILIES)
def test_it_is_not_in_the_vpn_nor_in_evpn(found, family):
    assert found
    leaf = get_topogen().gears["leaf1"]
    prefix, size = SUMMARY[family].split("/")
    assert SUMMARY[family] not in leaf.vtysh_cmd("show bgp %s vpn json" % family)
    evpn = leaf.vtysh_cmd("show bgp l2vpn evpn route type prefix json")
    assert "[%s]:[%s]" % (size, prefix) not in evpn


@pytest.mark.parametrize("family", fabric.FAMILIES)
def test_the_show_says_why(found, family):
    assert found
    shown = (
        get_topogen()
        .gears["leaf1"]
        .vtysh_cmd(
            "show bgp vrf %s %s unicast %s"
            % (fabric.vrf(PAIR, "s"), family, SUMMARY[family])
        )
    )
    assert "not announced (domainPathNotKnown)" in shown
    assert "not leaked (domainPathNotKnown)" in shown
