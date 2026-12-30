#!/usr/bin/env python3
# SPDX-License-Identifier: ISC

# Copyright (c) 2026 Robin Christ for partimus GmbH

"""
A policy and the place that names it change in one commit, in bgpd --model.
Each place names policy OLD, then a commit moves it to NEW and deletes OLD,
then a commit takes the place away and deletes NEW. After each commit the
routers hold what the configuration says: nothing is left of a policy that
is deleted, and no session is reset.

The routers are those of this directory: r2 sends r1 A, B and D (D with a
longer AS path), and E and F, which carry r1's own AS. r1 sends r3 and r4
what it has.
"""

import json
import re

import pytest
from lib import policy_model
from lib.mgmt_edit import config_loads_ok, edits_ok
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

R2 = "192.0.2.2"
R3 = "192.0.2.3"
R4 = "192.0.2.4"
A = "203.0.113.0/24"
B = "203.0.114.0/24"
D = "203.0.115.0/24"
E = "203.0.116.0/24"
F = "203.0.117.0/24"
AGGREGATE = "203.0.112.0/22"
OWN = "198.51.100.0/24"
CONNECTED = "192.0.2.0/24"
DEFAULT = "0.0.0.0/0"
ALL = {A, B, D}

BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
AF = "address-family/ipv4-unicast"
R2_AF = BGP + "/neighbor[address='%s']/%s" % (R2, AF)
R3_AF = BGP + "/neighbor[address='%s']/%s" % (R3, AF)
R1_AF = BGP + "/" + AF
CONDITION = R3_AF + "/conditional-advertisement"
SUMMARY = R1_AF + "/aggregate[prefix='%s']" % AGGREGATE

INSTANCE = {
    "autonomous-system": 65001,
    "ebgp-requires-policy": False,
    "network-requires-rib-route": False,
    # longer than a step waits: what comes, comes from the commit
    "conditional-advertisement-interval": 240,
    "neighbor-defaults": {"timers": {"connect-retry": 1}},
    "neighbor": [
        {
            "address": address,
            "remote-as": remote,
            "address-family": {"ipv4-unicast": {"admin-state": "enable"}},
        }
        for address, remote in ((R2, 65002), (R3, 65003), (R4, 65004))
    ],
}


@pytest.fixture(scope="module")
def tgen(request):
    "r1 to r4 with bgpd --model, on s1."
    tgen = Topogen({"s1": ("r1", "r2", "r3", "r4")}, request.module.__name__)
    tgen.start_topology()
    for name in ("r1", "r2", "r3", "r4"):
        tgen.gears[name].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


class Policy:
    "A policy of a name: the edits that make it, and where it is."

    def __init__(self, name, made, there):
        self.name = name
        self.made = made
        self.there = there


def prefix_list(name, prefix):
    entry = policy_model.prefix(5, "permit", prefix)
    lists = [policy_model.prefix_list("ipv4", name, entry)]
    made = ("merge", policy_model.FILTERS, policy_model.filters(prefix_lists=lists))
    return Policy(name, [made], [policy_model.at_prefix_list("ipv4", name)])


def access_list(name, prefix):
    entry = policy_model.entry(5, "permit", ipv4_prefix=prefix, ipv4_exact_match=True)
    lists = [policy_model.access_list("ipv4", name, entry)]
    made = ("merge", policy_model.FILTERS, policy_model.filters(access_lists=lists))
    return Policy(name, [made], [policy_model.at_access_list("ipv4", name)])


def as_path_list(name, regex):
    entry = policy_model.entry(5, "permit", regex=regex)
    lists = policy_model.bgp_lists(as_path=[policy_model.as_path_list(name, entry)])
    made = ("merge", policy_model.BGP_LISTS, lists)
    return Policy(name, [made], [policy_model.at_as_path_list(name)])


def route_map(name, prefix, metric=None):
    """It permits what its prefix-list of the same name permits, and sets
    a metric."""
    named = prefix_list(name, prefix)
    match = policy_model.match("ipv4-prefix-list", name)
    actions = [policy_model.action("set-metric", metric)] if metric else None
    entry = policy_model.entry(10, "permit", [match], actions)
    maps = policy_model.route_maps(policy_model.route_map(name, entry))
    made = [("merge", policy_model.ROUTE_MAPS, maps)]
    return Policy(
        name, named.made + made, [policy_model.at_route_map(name)] + named.there
    )


def put(xpath, value):
    """The edit that writes value to the node of xpath, a leaf of BGP or an
    entry of one of its lists."""
    name, key, entry = re.search(
        r"([a-z0-9-]+)(?:\[(\w+)='([^']+)'\])?$", xpath
    ).groups()
    if key:
        value = [dict(value, **{key: entry})]
    return ("merge", xpath, {"frr-bgp:" + name: value})


# What the routers hold.


def table(router):
    "The prefixes of router's IPv4 unicast table that have a best path."
    out = json.loads(router.vtysh_cmd("show bgp ipv4 unicast json"))
    return {
        prefix
        for prefix, paths in out["routes"].items()
        if any(path.get("bestpath") is True for path in paths)
    }


def installed(router):
    "The BGP routes that zebra of router installed."
    out = json.loads(router.vtysh_cmd("show ip route bgp json"))
    return {
        prefix
        for prefix, routes in out.items()
        if any(route.get("installed") for route in routes)
    }


def metric(router):
    "The metric of the aggregate in router's table, 0 for none."
    out = json.loads(router.vtysh_cmd("show bgp ipv4 unicast %s json" % AGGREGATE))
    return [path.get("metric", 0) for path in out.get("paths", [])]


@retry(retry_timeout=30, retry_sleep=0.5)
def _wait_state(router, state, want):
    got = state(router)
    if got == want:
        return None
    return "%s of %s: %s, not %s" % (state.__name__, router.name, got, want)


def wait_state(router, state, want):
    result = _wait_state(router, state, want)
    assert result is None, result


def established(r1):
    "The established transitions of each of r1's neighbors."
    out = json.loads(r1.vtysh_cmd("show bgp neighbors json"))
    return {address: out[address]["connectionsEstablished"] for address in (R2, R3, R4)}


# The places. A row: the router that shows it, what it shows, the edits that
# prepare the place, the leaves that name a policy with the policies OLD and NEW
# for each, and what is seen with OLD, with NEW and without a policy.


def one(kind, xpath, old, new):
    "A place of one leaf."
    return [(xpath, kind("OLD", old), kind("NEW", new))]


SUMMARY_ALONE = {AGGREGATE}
PLACES = {
    "import-route-map": (
        "r1",
        table,
        [],
        one(route_map, R2_AF + "/import-route-map", A, B),
        ({A}, {B}, ALL),
    ),
    "export-route-map": (
        "r3",
        table,
        [],
        one(route_map, R3_AF + "/export-route-map", A, B),
        ({A}, {B}, ALL),
    ),
    "import-prefix-list": (
        "r1",
        table,
        [],
        one(prefix_list, R2_AF + "/import-prefix-list", A, B),
        ({A}, {B}, ALL),
    ),
    "export-prefix-list": (
        "r3",
        table,
        [],
        one(prefix_list, R3_AF + "/export-prefix-list", A, B),
        ({A}, {B}, ALL),
    ),
    "import-access-list": (
        "r1",
        table,
        [],
        one(access_list, R2_AF + "/import-access-list", A, B),
        ({A}, {B}, ALL),
    ),
    "export-access-list": (
        "r3",
        table,
        [],
        one(access_list, R3_AF + "/export-access-list", A, B),
        ({A}, {B}, ALL),
    ),
    "import-as-path-list": (
        "r1",
        table,
        [],
        one(
            as_path_list,
            R2_AF + "/import-as-path-list",
            "^65002$",
            "^65002 65002 65002$",
        ),
        ({A, B}, {D}, ALL),
    ),
    "export-as-path-list": (
        "r3",
        table,
        [],
        one(
            as_path_list,
            R3_AF + "/export-as-path-list",
            "^65002$",
            "^65002 65002 65002$",
        ),
        ({A, B}, {D}, ALL),
    ),
    "allow-own-as-route-map": (
        "r1",
        table,
        [put(R2_AF + "/allow-own-as", 1)],
        one(route_map, R2_AF + "/allow-own-as-route-map", E, F),
        (ALL | {E}, ALL | {F}, ALL | {E, F}),
    ),
    "unsuppress-route-map": (
        "r3",
        table,
        [put(SUMMARY, {"summary-only": True})],
        one(route_map, R3_AF + "/unsuppress-route-map", A, B),
        (SUMMARY_ALONE | {A}, SUMMARY_ALONE | {B}, SUMMARY_ALONE),
    ),
    # what the advertise-map permits is held back while the condition, a
    # route that is not there, is not met
    "conditional-advertisement": (
        "r3",
        table,
        [],
        [
            (
                CONDITION + "/advertise-route-map",
                route_map("OLD", A),
                route_map("NEW", B),
            ),
            (
                CONDITION + "/condition-route-map",
                route_map("OLD-CONDITION", OWN),
                route_map("NEW-CONDITION", OWN),
            ),
        ],
        ({B, D}, {A, D}, ALL),
    ),
    # sent while the map permits a route of the table
    "default-originate": (
        "r3",
        table,
        [put(R3_AF + "/default-originate/enabled", True)],
        one(route_map, R3_AF + "/default-originate/route-map", A, OWN),
        (ALL | {DEFAULT}, ALL, ALL | {DEFAULT}),
    ),
    "network": (
        "r3",
        table,
        [put(R1_AF + "/network[prefix='%s']" % OWN, {})],
        one(route_map, R1_AF + "/network[prefix='%s']/route-map" % OWN, OWN, A),
        (ALL | {OWN}, ALL, ALL | {OWN}),
    ),
    "aggregate": (
        "r3",
        metric,
        [put(SUMMARY, {})],
        [
            (
                SUMMARY + "/route-map",
                route_map("OLD", AGGREGATE, 10),
                route_map("NEW", AGGREGATE, 20),
            )
        ],
        ([10], [20], [0]),
    ),
    "suppress-route-map": (
        "r3",
        table,
        [put(SUMMARY, {})],
        one(route_map, SUMMARY + "/suppress-route-map", A, B),
        (SUMMARY_ALONE | {B, D}, SUMMARY_ALONE | {A, D}, SUMMARY_ALONE | ALL),
    ),
    "redistribute": (
        "r3",
        table,
        [put(R1_AF + "/redistribute[protocol='connected']", {})],
        one(
            route_map,
            R1_AF + "/redistribute[protocol='connected']/route-map",
            CONNECTED,
            A,
        ),
        (ALL | {CONNECTED}, ALL, ALL | {CONNECTED}),
    ),
    "rib-route-map": (
        "r1",
        installed,
        [],
        one(route_map, R1_AF + "/rib-route-map", A, B),
        ({A}, {B}, ALL),
    ),
}


def test_sessions(tgen):
    "r1's neighbors come up, r1, r3 and r4 have r2's routes without the looped ones."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    for name in ("r1", "r2", "r3", "r4"):
        config_loads_ok(tgen.gears[name])
    edits_ok(r1, [("replace", BGP, {"frr-bgp:bgp": INSTANCE})])
    for name in ("r1", "r3", "r4"):
        wait_state(tgen.gears[name], table, ALL)
    wait_state(r1, installed, ALL)


@pytest.mark.parametrize("name", PLACES)
def test_a_policy_goes_with_its_place(tgen, name):
    "The place names OLD, moves to NEW while OLD goes, and goes with NEW."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router, state, prepared, leaves, (with_old, with_new, without) = PLACES[name]
    r1, shown = tgen.gears["r1"], tgen.gears[router]
    before = established(r1)
    condition = CONDITION + "/condition"

    edits = list(prepared)
    for xpath, old, _ in leaves:
        edits += old.made + [put(xpath, old.name)]
    if name == "conditional-advertisement":
        edits.append(put(condition, "exist"))
    edits_ok(r1, edits)
    wait_state(shown, state, with_old)

    edits = []
    for xpath, old, new in leaves:
        edits += new.made + [put(xpath, new.name)]
        edits += [("delete", policy, None) for policy in old.there]
    edits_ok(r1, edits)
    wait_state(shown, state, with_new)

    edits = []
    for xpath, _, new in leaves:
        edits += [("delete", policy, None) for policy in [xpath] + new.there]
    if name == "conditional-advertisement":
        edits.append(("delete", condition, None))
    edits_ok(r1, edits)
    wait_state(shown, state, without)

    assert established(r1) == before, "a session was reset"
    edits_ok(r1, [("replace", BGP, {"frr-bgp:bgp": INSTANCE})])
    for each in ("r1", "r3", "r4"):
        wait_state(tgen.gears[each], table, ALL)
    wait_state(r1, installed, ALL)
