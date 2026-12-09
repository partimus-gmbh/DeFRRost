#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The redistribution of the base instance in a model bgpd: the lists
redistribute, redistribute-ospf-instance, redistribute-table and
redistribute-table-direct. r1 has the static routes 10.9.1.0/24 and
2001:db8:9::/64.

- redistribute static with metric 50, then 60: r2 has the route with that
  MED (ORIGIN incomplete); metric unset: the route's own metric, 0; the
  entry removed: r2 has no route. IPv6 the same over r2's IPv6 session.
- The protocol by the family: ospf and rip of IPv6 are ospf6 and ripng in
  what bgpd runs with.
- redistribute-ospf-instance 2, redistribute-table 10 and
  redistribute-table-direct 10 (no routes of them here): in what bgpd
  runs with, with a metric, changed, removed.
- The tree reached live is the one of a cold start (same_tree()).
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lists_lib import TOPOLOGY, r2_has, r2_has_is, start, up
from scalars_lib import (
    commit,
    family,
    family_lines,
    lines_are,
    remove,
    same_tree,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

NAMES = ("r1", "r2")
V4 = "address-family ipv4 unicast"
V6 = "address-family ipv6 unicast"
STATIC = "10.9.1.0/24"
STATIC6 = "2001:db8:9::/64"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, NAMES)
    yield tgen
    tgen.stop_topology()


def redistribute(name, entry):
    "entry in the list redistribute of the family name."
    return family(name, {"redistribute": [entry]})


def static_at_r2(prefix, med):
    "What r2 has from r1 of prefix: the redistributed route with med, None: none."
    return {prefix: [("65001", med, "incomplete")] if med is not None else []}


def test_the_sessions_come_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    up(tgen, NAMES)


@pytest.mark.parametrize(
    "name,prefix,header", [("ipv4-unicast", STATIC, V4), ("ipv6-unicast", STATIC6, V6)]
)
def test_static_with_metric(tgen, name, prefix, header):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    path = "%s/redistribute[protocol='static']" % name
    commit(r1, redistribute(name, {"protocol": "static", "metric": 50}))
    wait_for(r2_has_is(r2, static_at_r2(prefix, 50)), "MED 50 at r2")
    wait_for(
        lines_are(r1, header, ["redistribute static metric 50"], "redistribute"),
        "in bgpd",
    )
    commit(r1, redistribute(name, {"protocol": "static", "metric": 60}))
    wait_for(r2_has_is(r2, static_at_r2(prefix, 60)), "MED 60 at r2")
    remove(r1, path + "/metric")
    wait_for(r2_has_is(r2, static_at_r2(prefix, 0)), "metric unset: the route's 0")
    wait_for(
        lines_are(r1, header, ["redistribute static"], "redistribute"),
        "metric unset in bgpd",
    )
    remove(r1, path)
    wait_for(r2_has_is(r2, static_at_r2(prefix, None)), "removed: no route at r2")
    wait_for(lines_are(r1, header, [], "redistribute"), "removed from bgpd")


def test_protocols_of_ipv6(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit(
        r1,
        family(
            "ipv6-unicast",
            {"redistribute": [{"protocol": "ospf"}, {"protocol": "rip"}]},
        ),
    )
    wait_for(
        lines_are(r1, V6, ["redistribute ripng", "redistribute ospf6"], "redistribute"),
        "ospf6 and ripng in bgpd",
    )
    remove(r1, "ipv6-unicast/redistribute[protocol='ospf']")
    remove(r1, "ipv6-unicast/redistribute[protocol='rip']")
    wait_for(lines_are(r1, V6, [], "redistribute"), "removed from bgpd")


NUMBERED = [
    (
        "redistribute-ospf-instance",
        {"instance": 2},
        "[instance='2']",
        "redistribute ospf 2",
    ),
    (
        "redistribute-table",
        {"table-id": 10},
        "[table-id='10']",
        "redistribute table 10",
    ),
    (
        "redistribute-table-direct",
        {"table-id": 10},
        "[table-id='10']",
        "redistribute table-direct 10",
    ),
]


@pytest.mark.parametrize(
    "lst,key,predicate,line", NUMBERED, ids=[case[0] for case in NUMBERED]
)
def test_numbered(tgen, lst, key, predicate, line):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    path = "ipv4-unicast/%s%s" % (lst, predicate)
    entry = dict(key)
    commit(r1, family("ipv4-unicast", {lst: [entry]}))
    wait_for(lines_are(r1, V4, [line], "redistribute"), "in bgpd")
    entry["metric"] = 5
    commit(r1, family("ipv4-unicast", {lst: [entry]}))
    wait_for(lines_are(r1, V4, [line + " metric 5"], "redistribute"), "metric 5")
    entry["metric"] = 6
    commit(r1, family("ipv4-unicast", {lst: [entry]}))
    wait_for(lines_are(r1, V4, [line + " metric 6"], "redistribute"), "metric 6")
    remove(r1, path + "/metric")
    wait_for(lines_are(r1, V4, [line], "redistribute"), "metric unset")
    remove(r1, path)
    wait_for(lines_are(r1, V4, [], "redistribute"), "removed from bgpd")


def test_the_same_tree_after_a_cold_start(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(r1, redistribute("ipv4-unicast", {"protocol": "static", "metric": 70}))
    commit(r1, redistribute("ipv6-unicast", {"protocol": "static", "metric": 71}))
    commit(
        r1, family("ipv4-unicast", {"redistribute-ospf-instance": [{"instance": 3}]})
    )
    wait_for(r2_has_is(r2, static_at_r2(STATIC, 70)), "MED 70 at r2")
    wait_for(r2_has_is(r2, static_at_r2(STATIC6, 71)), "MED 71 at r2")

    def observe():
        return {
            "bgpd": [
                [l for l in family_lines(r1, header) if l.startswith("redistribute")]
                for header in (V4, V6)
            ],
            "r2": r2_has(r2, [STATIC, STATIC6]),
        }

    same_tree(tgen, observe, "the redistribution", NAMES, topology=TOPOLOGY)
