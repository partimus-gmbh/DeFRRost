#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Policies that ask where an AS stands in a path, with the ASes in the entry or in
an as-number-list, and that take the ASes of a list out of it.

s1 is a spine in AS 64501 and l1 a leaf in AS 64500. The leaf's own AS stands in
some of the paths, which come from another leaf of it. l1 asks by IN what it
takes from s1, and by OUT what it sends to x1 in AS 64520.
"""

import os

import pytest
from lib.mgmt_edit import edit_ok, edit_refused, native_edit_refused
from lib.policy_statements import (
    ROOT,
    alone,
    at,
    at_statement,
    entry,
    entry_alone,
    listed,
    statement,
)
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

ONCE = "198.51.100.0/24"
IN_A_ROW = "198.51.101.0/24"
APART = "203.0.113.0/24"
SPINE = "10.9.0.0/24"
AS_SET = "10.8.0.0/16"

# what l1 has from s1
PATHS = {
    ONCE: "64501 64500 64510",
    IN_A_ROW: "64501 64500 64500 64510",
    APART: "64501 64500 64510 64500",
    SPINE: "64501",
    AS_SET: "64501 {64510,64511}",
}

EVERY = set(PATHS)


@pytest.fixture(scope="module")
def tgen(request):
    topology = {"sw1": ("s1", "l1"), "sw2": ("l1", "x1")}
    tgen = Topogen(topology, request.module.__name__)
    tgen.start_topology()
    for name in ("s1", "l1", "x1"):
        tgen.gears[name].load_frr_config(os.path.join(CWD, name, "frr.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def fixture_running(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


@retry(retry_timeout=60, retry_sleep=0.5)
def wait_paths(router, expected):
    "The routes of the router are those of expected, {prefix: AS path}."
    out = router.vtysh_cmd("show bgp ipv4 unicast json", isjson=True)
    got = {
        prefix: paths[0].get("path", "")
        for prefix, paths in out.get("routes", {}).items()
    }
    return None if got == expected else "%s has %s" % (router.name, got)


def received(prefixes):
    return {prefix: PATHS[prefix] for prefix in prefixes}


def sent(prefixes):
    return {prefix: "64500 " + PATHS[prefix] for prefix in prefixes}


def with_own_as():
    "What x1 has where l1 writes its own AS in the place of 64510."
    return {
        prefix: "64500 " + PATHS[prefix].replace("64510", "64500")
        for prefix in EVERY - {AS_SET}
    }


def write(router, name, *entries, default=None):
    policy = statement(name, *entries, default=default)
    edit_ok(router, "replace", at_statement(name), alone(policy))


def test_every_route(tgen):
    "Without a condition each router has all of them."
    assert wait_paths(tgen.gears["l1"], received(EVERY)) is None
    assert wait_paths(tgen.gears["x1"], sent(EVERY)) is None


CASES = [
    ({"origin": {"as-number": [64510]}}, {ONCE, IN_A_ROW, AS_SET}),
    ({"transit": {"as-number-list": "CUSTOMERS"}}, {APART}),
    ({"transit": {"as-number": [64500]}}, {ONCE, IN_A_ROW, APART}),
    ({"neighbor": {"as-number": [64501]}}, EVERY),
    ({"neighbor": {"as-number": [64500, 64510]}}, set()),
    ({"anywhere": {"as-number-list": "CUSTOMERS"}}, EVERY - {SPINE}),
    (
        {"transit": {"as-number": [64500]}, "origin": {"as-number": [64500]}},
        {APART},
    ),
    (
        {"occurrences": {"as-number": [64500], "counting": "separate", "min-count": 2}},
        {APART},
    ),
    (
        {
            "occurrences": {
                "as-number": [64500],
                "counting": "consecutive",
                "min-count": 2,
            }
        },
        {IN_A_ROW},
    ),
    ({"occurrences": {"counting": "total", "min-count": 2}}, {IN_A_ROW, APART}),
    ({"occurrences": {"counting": "separate", "max-count": 1}}, EVERY - {APART}),
    (
        {
            "occurrences": {
                "as-number-list": "CUSTOMERS",
                "counting": "total",
                "max-count": 0,
            }
        },
        {SPINE},
    ),
    ({"max-length": 3}, {ONCE, SPINE, AS_SET}),
    ({"max-length-without-prepends": 3}, EVERY - {APART}),
    ({"min-length-without-prepends": 4}, {APART}),
    ({"as-set": [None]}, {AS_SET}),
]


@pytest.mark.parametrize("asked,taken", CASES, ids=[str(i) for i in range(len(CASES))])
def test_condition(tgen, asked, taken):
    "What the condition says of each route, at the import and at the export."
    l1, x1 = tgen.gears["l1"], tgen.gears["x1"]
    asks = entry("asked", {"as-path": asked})

    write(l1, "OUT", default="accept")
    write(l1, "IN", asks, default="reject")
    assert wait_paths(l1, received(taken)) is None
    assert wait_paths(x1, sent(taken)) is None

    write(l1, "IN", default="accept")
    write(l1, "OUT", asks, default="reject")
    assert wait_paths(l1, received(EVERY)) is None
    assert wait_paths(x1, sent(taken)) is None


CUSTOMERS = at("as-number-list", "CUSTOMERS")


def change_list(router, **members):
    held = listed("as-number-list", "CUSTOMERS", **members)
    edit_ok(router, "replace", CUSTOMERS, alone(held))


def test_the_list_changes(tgen):
    "Another list is asked about the routes that are there, at both ends."
    l1, x1 = tgen.gears["l1"], tgen.gears["x1"]
    asks = entry("asked", {"as-path": {"origin": {"as-number-list": "CUSTOMERS"}}})

    write(l1, "OUT", asks, default="reject")
    assert wait_paths(x1, sent({ONCE, IN_A_ROW, AS_SET})) is None
    change_list(l1, range=[{"first": 64499, "last": 64500}])
    assert wait_paths(l1, received(EVERY)) is None
    assert wait_paths(x1, sent({APART})) is None

    write(l1, "OUT", default="accept")
    write(l1, "IN", asks, default="reject")
    assert wait_paths(l1, received({APART})) is None
    change_list(l1, well_known=["documentation"])
    assert wait_paths(l1, received(EVERY)) is None
    change_list(l1, well_known=["private"], as_number=[64501])
    assert wait_paths(l1, received({SPINE})) is None
    assert wait_paths(x1, sent({SPINE})) is None


def test_show(tgen):
    "bgpd says the ranges that it asks and the clauses of an entry."
    l1 = tgen.gears["l1"]
    members = ["64501", "64512-65534", "4200000000-4294967294"]

    shown = {"as-number-list": {"CUSTOMERS": {"count": 3, "members": members}}}
    for command in ("show bgp as-number-list", "show bgp as-number-list CUSTOMERS"):
        assert l1.vtysh_cmd(command + " json", isjson=True) == shown, command
        assert l1.vtysh_cmd(command).splitlines() == [
            "as-number-list CUSTOMERS: 3 members"
        ] + ["    " + member for member in members], command
    text = l1.vtysh_cmd("show bgp as-number-list NOBODY")
    assert "Can't find specified as-number-list" in text, text

    count = {"as-number": [64500], "counting": "separate", "min-count": 2}
    asked = {
        "origin": {"as-number-list": "CUSTOMERS"},
        "occurrences": count,
        "max-length-without-prepends": 3,
        "as-set": [None],
    }
    taken_out = {"as-path": {"exclude": {"as-number-list": "CUSTOMERS"}}}
    write(l1, "IN", entry("asked", {"as-path": asked}, taken_out), default="accept")

    @retry(retry_timeout=30, retry_sleep=0.5)
    def wait_clauses():
        out = l1.vtysh_cmd("show route-map IN json", isjson=True)
        rule = out["bgpd"]["IN"]["rules"][0]
        want = {
            "as-path/origin as-number-list CUSTOMERS",
            "as-path/occurrences as-number 64500 counting separate min-count 2",
            "as-path/max-length-without-prepends 3",
            "as-path/as-set",
        }
        if set(rule["matchClauses"]) != want or "inactiveClauses" in rule:
            return rule
        if rule["setClauses"] != ["as-path/exclude as-number-list CUSTOMERS"]:
            return rule
        return None

    assert wait_clauses() is None


def test_exclude_and_replace(tgen):
    "The ASes of a list go, or become another one, on the way in and out."
    l1, x1 = tgen.gears["l1"], tgen.gears["x1"]
    change_list(l1, range=[{"first": 64510, "last": 64511}])

    out = {"as-path": {"exclude": {"as-number-list": "CUSTOMERS"}}}
    write(l1, "OUT", default="accept")
    write(l1, "IN", entry("all", {}, out))
    without = {
        ONCE: "64501 64500",
        IN_A_ROW: "64501 64500 64500",
        APART: "64501 64500 64500",
        SPINE: "64501",
        AS_SET: "64501",
    }
    assert wait_paths(l1, without) is None

    write(l1, "IN", default="accept")
    write(l1, "OUT", entry("all", {}, out))
    assert wait_paths(l1, received(EVERY)) is None
    assert wait_paths(x1, {p: "64500 " + path for p, path in without.items()}) is None

    # the AS set would be one with the same AS twice
    single = entry("set", {"as-path": {"as-set": [None]}}, "reject")
    own = {"as-number-list": "CUSTOMERS", "with": "local-as"}
    write(l1, "OUT", single, entry("all", {}, {"as-path": {"replace": own}}))
    assert wait_paths(x1, with_own_as()) is None


def test_refused(tgen):
    "A commit that says too little is refused and says what to write."
    l1, x1 = tgen.gears["l1"], tgen.gears["x1"]
    bad = entry("bad", {"as-path": {"occurrences": {"min-count": 2}}})
    edit_refused(
        l1,
        "replace",
        at_statement("IN", "bad"),
        entry_alone(bad),
        "counting total, separate or consecutive",
        ROOT,
    )
    native_edit_refused(
        l1, "delete", CUSTOMERS, None, "as-path/replace/as-number-list", [ROOT]
    )
    assert wait_paths(l1, received(EVERY)) is None
    assert wait_paths(x1, with_own_as()) is None


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("memory leak test disabled")
    tgen.report_memory_leaks()
