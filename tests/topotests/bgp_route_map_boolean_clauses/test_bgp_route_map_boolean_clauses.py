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
from lib import policy_model
from lib.mgmt_edit import config_loads_ok, native_edit_ok, native_edit_refused
from lib.policy_model import running
from lib.topogen import Topogen, get_topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

# name, clause kind, clause, boolean operand
CLAUSES = [
    ("PEER", "match", "peer", "peer-local"),
    ("PREFER", "set", "ipv6-prefer-global", "preference"),
    ("PEERADDR", "set", "ipv6-peer-address", "preference"),
    ("COMM", "set", "set-community", "community-none"),
    ("LCOMM", "set", "set-large-community", "large-community-none"),
    ("ECOMM", "set", "set-extcommunity-none", "extcommunity-none"),
    ("RTT", "set", "set-metric", "use-round-trip-time"),
    ("ADDRTT", "set", "set-metric", "add-round-trip-time"),
    ("SUBRTT", "set", "set-metric", "subtract-round-trip-time"),
    ("IGP", "set", "set-metric", "use-igp"),
    ("AIGP", "set", "set-metric", "use-aigp"),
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


def built(kind, clause, leaf, value):
    "The clause with its operand leaf at value."
    build = policy_model.match if kind == "match" else policy_model.action
    return build(clause, **{leaf: value})


def route_map(name, kind, clause, leaf, value):
    "The route-map name with one permit entry of the clause, leaf at value."
    key = "matches" if kind == "match" else "actions"
    clauses = {key: [built(kind, clause, leaf, value)]}
    entry = policy_model.entry(10, "permit", **clauses)
    return policy_model.route_maps(policy_model.route_map(name, entry))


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


def leaf_value(router, name, kind, clause, leaf):
    "What entry 10 of route-map name holds for the operand, None for nothing."
    data = running(router, policy_model.ROUTE_MAP)
    entry = policy_model.entry_at(data, "route-map", name, 10)
    if entry is None:
        return None
    values = (
        policy_model.match_values if kind == "match" else policy_model.action_values
    )
    (key,) = policy_model.value_of(built(kind, clause, leaf, True))
    for value in values(entry, clause):
        if key in value:
            return value[key]
    return None


NO_RULE = {"match": [], "set": [], "inactive": []}


def test_started(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    config_loads_ok(tgen.gears["r1"])


@pytest.mark.parametrize("name,kind,clause,leaf", CLAUSES)
def test_false_refused(tgen, name, kind, clause, leaf):
    """The clause with its leaf false is refused, new and as a change
    from true: bgpd keeps the rule of true and holds no map of false."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    changed, fresh = name + "-CHANGED", name + "-FRESH"
    native_edit_ok(r1, "merge", "/", route_map(changed, kind, clause, leaf, True))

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
            route_map(rmap, kind, clause, leaf, False),
            REFUSAL,
            [policy_model.ROUTE_MAPS],
        )
    assert leaf_value(r1, changed, kind, clause, leaf) is True
    assert leaf_value(r1, fresh, kind, clause, leaf) is None
    assert bgpd_entry(r1, fresh) is None
    wait_entry(r1, changed, held)


@pytest.mark.parametrize("name,kind,clause,leaf", CLAUSES)
def test_true_then_removed(tgen, name, kind, clause, leaf):
    """An entry created with the leaf true takes the rule, and the
    clause's removal removes it."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    fresh = name + "-FRESH"
    native_edit_ok(r1, "merge", "/", route_map(fresh, kind, clause, leaf, True))

    @retry(retry_timeout=30, retry_sleep=0.5)
    def installed():
        got = bgpd_entry(r1, fresh)
        assert got is not None and got[kind], "bgpd holds %s as %s" % (fresh, got)

    installed()
    at = policy_model.at_match if kind == "match" else policy_model.at_action
    native_edit_ok(r1, "delete", at(fresh, 10, clause))
    wait_entry(r1, fresh, NO_RULE)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
