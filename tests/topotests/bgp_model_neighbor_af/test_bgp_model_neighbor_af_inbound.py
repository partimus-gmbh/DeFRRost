#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Inbound settings of a neighbor in its families, toward r2 (classic, AS
65002), which has route refresh and exchanges IPv4 and IPv6 unicast with
r1; r1 keeps no routes of r2 (no keep-pre-policy-routes). r2 sends r1
203.0.113.0/24 and is passive toward r1.

- weight and allow-own-as of IPv4 unicast and weight of IPv6 unicast
  changed in one commit: r2 receives one ROUTE-REFRESH of each family (its
  log, debug bgp neighbor-events), no more, and its session stays; r1
  holds r2's route with the new weight.
  The setters replay per call; the hold of the commit sends one per family.
- site-of-origin set, changed and removed: each commit one Cease at r2
  (peer_soo_set() removes and sets its flag: two resets of one commit),
  and bgpd runs with the value of the tree.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from neighbor_af_lib import (
    R1,
    R2,
    after_change,
    backend,
    classic_peer,
    established,
    lines_are,
    loads_ok,
    log_length,
    log_since,
    path_from,
    put,
    session,
    stays_up,
    start,
    tree_of,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PREFIX = "203.0.113.0/24"
V4 = "address-family ipv4 unicast"
SOO = "neighbor %s soo" % R2


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def tree(v4, v6):
    "r1's tree: r2 in IPv4 and IPv6 unicast with the leaves v4 and v6 there."
    return tree_of(
        [
            {
                "address": R2,
                "remote-as": 65002,
                "address-family": {
                    "ipv4-unicast": v4,
                    "ipv6-unicast": dict(v6, **{"admin-state": "enable"}),
                },
            }
        ]
    )


def weight_is(r1, weight):
    "A check: r1 holds r2's route with weight (the JSON has no weight 0)."

    def check():
        path = path_from(r1, PREFIX, R2)
        if path is None:
            return "r1 has no %s from r2" % PREFIX
        got = path.get("weight", 0)
        return None if got == weight else "weight %s at r1, not %s" % (got, weight)

    return check


def test_the_route_comes(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    wait_for(backend(r1), "bgpd is no backend of mgmtd")
    classic_peer(
        r2,
        65002,
        R1,
        " neighbor %s passive\n"
        " address-family ipv4 unicast\n"
        "  network %s\n"
        " exit-address-family\n"
        " address-family ipv6 unicast\n"
        "  neighbor %s activate\n"
        " exit-address-family\n" % (R1, PREFIX, R1),
    )
    put(r1, tree({"weight": 100, "allow-own-as": 2}, {"weight": 100}))
    wait_for(established(r2, R1), "r2 never reached r1")
    wait_for(weight_is(r1, 100), "the first weight")


def requests(lines, family):
    """The ROUTE-REFRESH requests for family ("IPv4/unicast") that r2's log
    lines say it received (debug bgp neighbor-events)."""
    text = "rcvd route-refresh (REQUEST) for %s" % family
    return len([line for line in lines if line.endswith(text)])


def test_one_refresh_per_family(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)
    at = log_length(r2)
    put(r1, tree({"weight": 200, "allow-own-as": 3}, {"weight": 200}))
    wait_for(weight_is(r1, 200), "the new weight")

    def one_each():
        lines = log_since(r2, at)
        got = (requests(lines, "IPv4/unicast"), requests(lines, "IPv6/unicast"))
        if got == (1, 1):
            return None
        return (
            "r2 received %d ROUTE-REFRESHes of IPv4 and %d of IPv6, not one each" % got
        )

    wait_for(one_each, "not one ROUTE-REFRESH per family")
    wait_for(stays_up(r2, R1, before), "the session changed")
    assert one_each() is None, one_each()


def test_site_of_origin_one_cease(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for local, lines in ((7, [SOO + " 65002:7"]), (8, [SOO + " 65002:8"]), (None, [])):
        v4 = {"weight": 200, "allow-own-as": 3}
        if local is not None:
            v4["site-of-origin"] = {
                "as2": {"global-admin": 65002, "local-admin": local}
            }
        before = session(r2, R1)
        put(r1, tree(v4, {"weight": 200}))
        wait_for(lines_are(r1, V4, lines, SOO), "site-of-origin %s" % local)
        after_change(r2, R1, before, True)
