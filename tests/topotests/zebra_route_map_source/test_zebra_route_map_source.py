#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The source address of a route-map (set src) and the routes of a group.

Routes over one next hop share one group in zebra. r1 has two such routes in
the main table and two in table 10. zebra asks a route-map about a next hop
of the group for two users that are not the route itself: the next hop
tracking of a protocol (sharpd tracks an address that 10.50.1.0/24
resolves) and the import of table 10. Whether that map accepts or denies
behind the entry with the set src, the source address appears on no route
that shares the group.

Both ask for the answer alone: the source is neither on what zebra tracks nor
on the routes that the import makes. Only the map of a route's own protocol
gives it a source.
"""

import functools
import json
import os

import pytest
from lib import policy_model
from lib.mgmt_edit import edit_ok
from lib.router_model import (
    install_filter,
    install_filter_xpath,
    table_import,
    table_import_delete,
    vrf_router_delete,
    vrf_router_merge,
)
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.mgmtd, pytest.mark.sharpd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

SOURCE = "10.0.0.77"
TRACKED = "10.50.1.1"
TABLE = 10
# the routes by their table, None for the main one
MAIN = [("10.50.1.0/24", None), ("10.50.2.0/24", None)]
IMPORTED = ["10.1.0.0/24", "10.2.0.0/24"]
SHARED = MAIN + [(prefix, TABLE) for prefix in IMPORTED]
SHARP_FILTER = "/next-hop-tracking/ipv4-filter/protocol[name='sharp']"


def awaited(check):
    "check asked until it returns None. What it last returned fails the test."
    asked = retry(retry_timeout=30)(check)

    @functools.wraps(check)
    def expect(*args):
        result = asked(*args)
        assert result is None, result

    return expect


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), extra_daemons=["sharpd", "staticd"]
    )
    tgen.start_router()
    make_maps(r1)
    yield tgen
    tgen.stop_topology()


@pytest.fixture(name="r1")
def fixture_r1(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears["r1"]


def make_maps(r1):
    """ACCEPT-* set the source and permit, DENY-* set it and go on to an
    entry that denies. One pair for each user, so that the count of a map's
    walks is that of its user."""
    source = [policy_model.action("src-address", SOURCE)]
    maps = []
    for user in ("NHT", "IMPORT", "PROTO"):
        maps.append(
            policy_model.route_map(
                "ACCEPT-" + user, policy_model.entry(10, "permit", actions=source)
            )
        )
        maps.append(
            policy_model.route_map(
                "DENY-" + user,
                policy_model.entry(10, "permit", actions=source, exit_policy="next"),
                policy_model.entry(20, "deny"),
            )
        )
    edit_ok(r1, "merge", policy_model.ROUTE_MAPS, policy_model.route_maps(*maps))


def routes(r1, prefix, table=None):
    where = "table %d " % table if table else ""
    out = r1.vtysh_cmd("show ip route %s%s json" % (where, prefix), isjson=True)
    return out.get(prefix, [])


def selected(r1, prefix, table=None):
    "The selected route of prefix, None without one."
    for route in routes(r1, prefix, table):
        if route.get("selected") and route.get("installed"):
            return route
    return None


def sources(route):
    return [nexthop.get("rmapSource") for nexthop in route["nexthops"]]


@awaited
def expect_group(r1):
    "All routes are installed over one group."
    found = [selected(r1, prefix, table) for prefix, table in SHARED]
    if not all(found):
        return "not all routes are installed"
    groups = {route["nexthopGroupId"] for route in found}
    return None if len(groups) == 1 else "the routes have groups %s" % groups


@awaited
def expect_asked(r1, name):
    "zebra asked the map."

    def invoked(value):
        if isinstance(value, dict):
            return value.get("invoked", 0) + sum(map(invoked, value.values()))
        return sum(map(invoked, value)) if isinstance(value, list) else 0

    out = json.loads(r1.vtysh_cmd("show route-map %s json" % name))
    return (
        None if invoked(out.get("zebra", {})) else "nobody asked %s: %s" % (name, out)
    )


@awaited
def expect_imported(r1, present):
    "The routes of table 10 are in the main table or not."
    for prefix in IMPORTED:
        found = [r for r in routes(r1, prefix) if r["protocol"] == "table"]
        if bool(found) != present:
            return "%s: %s" % (prefix, found)
    return None


def check_no_source(r1):
    "No route of the group has a source of a route-map, nor another group."
    found = {
        "%s table %s" % (prefix, table or "main"): sources(selected(r1, prefix, table))
        for prefix, table in SHARED
    }
    assert found == {name: [None] for name in found}
    expect_group(r1)


def test_before(r1):
    expect_group(r1)
    check_no_source(r1)


def track(r1, name):
    entry = {"name": "sharp", "route-map": name}
    tree = {"next-hop-tracking": {"ipv4-filter": {"protocol": [entry]}}}
    vrf_router_merge(r1, "default", tree)
    expect_asked(r1, name)


@awaited
def expect_tracked(r1, resolved):
    out = r1.vtysh_cmd("show ip nht json", isjson=True)
    entry = out.get("default", {}).get("ipv4", {}).get(TRACKED, {})
    if not entry:
        return "%s is not tracked: %s" % (TRACKED, out)
    filtered = [
        client.get("filtered")
        for resolution in entry.get("resolutions", [])
        for client in resolution.get("clientList", [])
        if client.get("protocol") == "sharp"
    ]
    return None if filtered == [not resolved] else "%s: %s" % (TRACKED, entry)


def check_tracked_source(r1):
    "The next hop that zebra tracks for sharpd has no source of a route-map."
    out = r1.vtysh_cmd("show ip nht json", isjson=True)
    (resolution,) = out["default"]["ipv4"][TRACKED]["resolutions"]
    assert sources(resolution) == [None]


def test_tracking_accepts(r1):
    "The map of sharpd's next hop tracking sets a source and permits."
    r1.vtysh_cmd("sharp watch nexthop %s" % TRACKED)
    track(r1, "ACCEPT-NHT")
    expect_tracked(r1, True)
    check_tracked_source(r1)
    check_no_source(r1)


def test_tracking_denies(r1):
    "The map sets a source and a later entry denies."
    track(r1, "DENY-NHT")
    expect_tracked(r1, False)
    check_tracked_source(r1)
    check_no_source(r1)
    vrf_router_delete(r1, "default", SHARP_FILTER)
    check_no_source(r1)


def test_import_accepts(r1):
    "The map of the import sets a source and permits."
    table_import(r1, "ipv4-unicast", TABLE, route_map="ACCEPT-IMPORT")
    expect_asked(r1, "ACCEPT-IMPORT")
    expect_imported(r1, True)
    check_no_source(r1)
    imported = [selected(r1, prefix) for prefix in IMPORTED]
    assert [sources(route) for route in imported] == [[None], [None]]


def test_import_denies(r1):
    "The map sets a source and a later entry denies: nothing is imported."
    table_import(r1, "ipv4-unicast", TABLE, route_map="DENY-IMPORT")
    expect_asked(r1, "DENY-IMPORT")
    expect_imported(r1, False)
    check_no_source(r1)
    table_import_delete(r1, "ipv4-unicast", TABLE)


@awaited
def expect_static(r1, active, source):
    "What the map of the protocol leaves of the static routes."
    for prefix, _ in MAIN:
        found = [
            (nexthop.get("active", False), nexthop.get("rmapSource"))
            for route in routes(r1, prefix)
            for nexthop in route["nexthops"]
        ]
        if found != [(active, source)]:
            return "%s: %s" % (prefix, found)
    return None


def test_protocol(r1):
    """The map of the static routes themselves gives them the source when it
    permits. One that denies leaves them inactive and without a source."""
    vrf_router_merge(r1, "default", install_filter("static", "ACCEPT-PROTO"))
    expect_static(r1, True, SOURCE)
    vrf_router_merge(r1, "default", install_filter("static", "DENY-PROTO"))
    expect_static(r1, False, None)
    vrf_router_delete(r1, "default", install_filter_xpath("static"))
    expect_static(r1, True, None)
    expect_group(r1)
