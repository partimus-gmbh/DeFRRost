#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A route-map clause whose operand is a boolean that means nothing when
false is refused at false: mgmtd refuses the commit, a new clause and a
change from true alike, and bgpd keeps what it held. True installs the
clause's rule, and the clause's removal removes it.

r1 runs mgmtd, zebra and a model bgpd, which gets its route-maps from
mgmtd.
"""

import json
import os

import pytest
from lib.mgmt_edit import config_loads_ok, native_edit_ok, native_edit_refused
from lib.policy_model import ROUTE_MAP, running
from lib.topogen import Topogen, get_topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

BGP = "frr-bgp-route-map:"
METRIC = "frr-route-map:set-metric"
# name, clause kind, identity, boolean operand leaf
CLAUSES = [
    ("PEER", "match", BGP + "peer", BGP + "peer-local"),
    ("PREFER", "set", BGP + "ipv6-prefer-global", BGP + "preference"),
    ("PEERADDR", "set", BGP + "ipv6-peer-address", BGP + "preference"),
    ("COMM", "set", BGP + "set-community", BGP + "community-none"),
    ("LCOMM", "set", BGP + "set-large-community", BGP + "large-community-none"),
    ("ECOMM", "set", BGP + "set-extcommunity-none", BGP + "extcommunity-none"),
    ("RTT", "set", METRIC, "use-round-trip-time"),
    ("ADDRTT", "set", METRIC, "add-round-trip-time"),
    ("SUBRTT", "set", METRIC, "subtract-round-trip-time"),
    ("IGP", "set", METRIC, "use-igp"),
    ("AIGP", "set", METRIC, "use-aigp"),
]
REFUSAL = "false has no meaning, delete the clause or the leaf instead"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), extra_daemons=[("bgpd", "--model")]
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def route_map(name, kind, identity, leaf, value):
    "The route-map name with one permit entry of the clause, leaf at value."
    if kind == "match":
        clause = {"condition": identity, "rmap-match-condition": {leaf: value}}
        key = "match-condition"
    else:
        clause = {"action": identity, "rmap-set-action": {leaf: value}}
        key = "set-action"
    entry = {"sequence": 10, "action": "permit", key: [clause]}
    return {ROUTE_MAP: {"route-map": [{"name": name, "entry": [entry]}]}}


def bgpd_entry(router, name):
    """bgpd's entry 10 of route-map name: its match, set and inactive
    clauses. None when bgpd does not hold the map."""
    text = router.vtysh_cmd("show route-map %s json" % name, daemon="bgpd")
    try:
        out = json.loads(text)
    except ValueError:
        out = None
    assert isinstance(out, dict), "bgpd did not answer: %r" % text
    maps = out.get("bgpd", out)
    if name not in maps:
        return None
    rules = [r for r in maps[name]["rules"] if r["sequenceNumber"] == 10]
    assert len(rules) == 1, "bgpd shows %s" % maps
    rule = rules[0]
    return {
        "match": rule["matchClauses"],
        "set": rule["setClauses"],
        "inactive": rule.get("inactiveClauses", []),
    }


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_entry(router, name, expected):
    got = bgpd_entry(router, name)
    assert got == expected, "bgpd holds %s as %s, not %s" % (name, got, expected)


def leaf_value(router, name, leaf):
    for rmap in running(router, ROUTE_MAP).get("route-map", []):
        if rmap["name"] != name:
            continue
        for entry in rmap["entry"]:
            for clause in entry.get("match-condition", []) + entry.get(
                "set-action", []
            ):
                for box in ("rmap-match-condition", "rmap-set-action"):
                    if leaf in clause.get(box, {}):
                        return clause[box][leaf]
    return None


NO_RULE = {"match": [], "set": [], "inactive": []}


def test_started(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    config_loads_ok(tgen.gears["r1"])


@pytest.mark.parametrize("name,kind,identity,leaf", CLAUSES)
def test_false_refused(tgen, name, kind, identity, leaf):
    """The clause with its leaf false is refused, new and as a change
    from true: bgpd keeps the rule of true and holds no map of false."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    changed, fresh = name + "-CHANGED", name + "-FRESH"
    native_edit_ok(r1, "merge", "/", route_map(changed, kind, identity, leaf, True))

    @retry(retry_timeout=30, retry_sleep=0.5)
    def installed():
        got = bgpd_entry(r1, changed)
        assert (
            got is not None and got[kind] and not got["inactive"]
        ), "bgpd holds %s as %s" % (changed, got)

    installed()
    held = bgpd_entry(r1, changed)
    for rmap in (changed, fresh):
        native_edit_refused(
            r1,
            "merge",
            "/",
            route_map(rmap, kind, identity, leaf, False),
            REFUSAL,
            ["/" + ROUTE_MAP],
        )
    assert leaf_value(r1, changed, leaf) is True
    assert leaf_value(r1, fresh, leaf) is None
    assert bgpd_entry(r1, fresh) is None
    wait_entry(r1, changed, held)


@pytest.mark.parametrize("name,kind,identity,leaf", CLAUSES)
def test_true_then_removed(tgen, name, kind, identity, leaf):
    """An entry created with the leaf true takes the rule, and the
    clause's removal removes it."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    fresh = name + "-FRESH"
    native_edit_ok(r1, "merge", "/", route_map(fresh, kind, identity, leaf, True))

    @retry(retry_timeout=30, retry_sleep=0.5)
    def installed():
        got = bgpd_entry(r1, fresh)
        assert got is not None and got[kind], "bgpd holds %s as %s" % (fresh, got)

    installed()
    clauses = "match-condition" if kind == "match" else "set-action"
    key = "condition" if kind == "match" else "action"
    native_edit_ok(
        r1,
        "delete",
        "/%s/route-map[name='%s']/entry[sequence='10']/%s[%s='%s']"
        % (ROUTE_MAP, fresh, clauses, key, identity),
    )
    wait_entry(r1, fresh, NO_RULE)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
