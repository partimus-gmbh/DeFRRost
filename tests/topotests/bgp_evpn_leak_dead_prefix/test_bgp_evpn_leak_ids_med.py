#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Two leaves that announce a lower MED than they got, and a prefix that both tenants have
from the router of a customer, s on leaf1 and t on leaf2. Both routers are in one AS, so
MED is compared.

Every leak gives a lower local preference here. Without that a leaf finds the route of
the other tenant the better one, with the MED that the other leaf made lower, and
withdraws its own. Both tenants then leave by the router whose route came first, and
where both leaves withdraw at the same moment, all begins anew.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.policy_statements import entry, statement
from lib.topogen import Topogen, get_topogen
from bgp_evpn_leak_dead_prefix import customers, fabric

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

PAIR = "one-as-lower"
MED = {"leaf1": 5, "leaf2": 4}
MED_OF_CUSTOMERS = 20
TIMES = 10
LEAVES = ("leaf1", "leaf2")


class Lowered(customers.Customers):
    def default_bgp(self, node):
        out = super().default_bgp(node)
        if node in MED:
            for neighbor in out["neighbor"]:
                evpn = neighbor["address-family"]["l2vpn-evpn"]
                evpn["export-policy"] = ["MED"]
        return out

    def tenant(self, pair, side, leaf):
        out = super().tenant(pair, side, leaf)
        for neighbor in out["frr-bgp:bgp"].get("neighbor", []):
            for family in neighbor["address-family"].values():
                family["import-policy"] = ["CUSTOMER"]
        return out

    def policies(self, node):
        made = {
            "MED": {"metric": {"set": MED.get(node, 0)}},
            "CUSTOMER": {"metric": {"set": MED_OF_CUSTOMERS}},
            fabric.LOWER: {"local-preference": {"set": 50}},
        }
        return [
            dict(statement(name, entry(10, {}, action)))
            for name, action in made.items()
        ]


FABRIC = Lowered((PAIR,), ids="all")


def setup_module(mod):
    if not topotest.platform_has_vrf() or not topotest.platform_has_evpn():
        pytest.skip("platform does not support VRF or EVPN")
    tgen = Topogen(FABRIC.build, mod.__name__)
    tgen.start_topology()
    FABRIC.start(tgen)


def teardown_module(_mod):
    FABRIC.stop()
    get_topogen().stop_topology()


def best(tgen):
    "family, to, leaf, side -> the MED and the AS path of the best route there."
    out = {}
    for leaf in LEAVES:
        for side in "st":
            for family in fabric.FAMILIES:
                name = "bgp vrf %s %s unicast" % (fabric.vrf(PAIR, side), family)
                routes = fabric.show(tgen.gears[leaf], name).get("routes", {})
                for to in customers.TO:
                    what = customers.DEFAULT[family]
                    if to == "prefix":
                        what = fabric.prefix(PAIR, family)
                    out[(family, to, leaf, side)] = [
                        (path.get("metric"), bool(path.get("locPrf") == 50))
                        for path in routes.get(what, [])
                        if path.get("bestpath")
                    ]
    return out


@pytest.fixture(name="seen", scope="module")
def fixture_seen():
    "The best routes behind each time that both routers have gone and come back."
    tgen = get_topogen()
    FABRIC.settled(tgen)
    out = [best(tgen)]
    for _ in range(TIMES):
        for state in ("down", "up"):
            for side in "st":
                FABRIC.link_of(tgen, PAIR, side, state)
            away = [(PAIR, "s"), (PAIR, "t")] if state == "down" else []
            FABRIC.settled(tgen, away)
        out.append(best(tgen))
    return out


def test_every_tenant_keeps_its_own_route(seen):
    "The one of its customer's router, or what the other leaf has of it."
    home = {"s": "leaf1", "t": "leaf2"}
    due = {
        (family, to, leaf, side): [
            (MED_OF_CUSTOMERS if home[side] == leaf else MED[home[side]], False)
        ]
        for family in fabric.FAMILIES
        for to in customers.TO
        for leaf in LEAVES
        for side in "st"
    }
    assert seen == [due] * (TIMES + 1)


def test_every_flow_has_an_answer(seen):
    assert seen
    tgen = get_topogen()
    lost = {}
    for leaf, side in FABRIC.hosts(PAIR):
        for family in fabric.FAMILIES:
            found = FABRIC.flows(tgen, PAIR, leaf, side, family, "prefix")
            if found["lost"] or found["expired"]:
                lost[(leaf, side, family)] = found
    assert not lost
