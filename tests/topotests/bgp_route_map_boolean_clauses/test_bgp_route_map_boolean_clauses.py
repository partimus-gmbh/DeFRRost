#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A word of an entry that has no value of its own, or one word for a value:
false in its place is refused, for a new entry and for one that has the word,
and bgpd keeps what it held. The word installs its clause, and its removal
removes it.

r1 runs mgmtd, zebra and a model bgpd, which gets its policies from
mgmtd.
"""

import json
import os

import pytest
from lib.mgmt_edit import config_loads_ok, native_edit_ok, native_edit_refused
from lib.policy_statements import (
    ROOT,
    at_statement,
    entry,
    found,
    policy,
    running,
    statement,
)
from lib.topogen import Topogen, get_topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

EMPTY = [None]
# what libyang says to false where a leaf has no value, and where it is one of
# several types
NO_VALUE = "Invalid non-empty-encoded"
NO_TYPE = "no matching subtype found"

# name, the word by its path below the entry, what it holds, the refusal
CLAUSES = [
    ("PEER", "from/received-from/this-router", EMPTY, NO_VALUE),
    ("PREFER", "action/next-hop/ipv6-prefer-global", EMPTY, NO_VALUE),
    ("PEERADDR", "action/next-hop/peer-address", EMPTY, NO_VALUE),
    ("COMM", "action/community/remove/all", EMPTY, NO_VALUE),
    ("LCOMM", "action/large-community/remove/all", EMPTY, NO_VALUE),
    ("ECOMM", "action/extended-community/remove/all", EMPTY, NO_VALUE),
    ("RTT", "action/metric/set", "round-trip-time", NO_TYPE),
    ("ADDRTT", "action/metric/add", "round-trip-time", NO_TYPE),
    ("SUBRTT", "action/metric/subtract", "round-trip-time", NO_TYPE),
    ("IGP", "action/metric/set", "igp", NO_TYPE),
    ("AIGP", "action/metric/set", "aigp", NO_TYPE),
]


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


def made(name, path, value):
    "The policy name with one accepting entry whose word at path is value."
    side, *nodes = path.split("/")
    for node in reversed(nodes):
        value = {node: value}
    sides = {"from": {}, "action": "accept", side: value}
    return policy(statement(name, entry(10, sides["from"], sides["action"])))


def side_of(path):
    "The key under which bgpd_entry() has the clause at path."
    return "match" if path.startswith("from/") else "set"


def bgpd_entry(router, name):
    """bgpd's entry 10 of policy name: its match, set and inactive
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
    rules = [r for r in maps[name]["rules"] if r["name"] == "10"]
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


def word_held(router, name, path):
    "What entry 10 of policy name has at path in running, None for nothing."
    held = found(running(router), "policy-statement", name, 10)
    for node in path.split("/"):
        if held is None:
            return None
        held = held.get(node)
    return held


NO_RULE = {"match": [], "set": [], "inactive": []}


def test_started(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    config_loads_ok(tgen.gears["r1"])


@pytest.mark.parametrize("name,path,value,refusal", CLAUSES)
def test_false_refused(tgen, name, path, value, refusal):
    """False in place of the word is refused, new and as a change: bgpd keeps
    the clause of the word and holds no policy of false."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    changed, fresh = name + "-CHANGED", name + "-FRESH"
    native_edit_ok(r1, "merge", "/", made(changed, path, value))

    @retry(retry_timeout=30, retry_sleep=0.5)
    def installed():
        got = bgpd_entry(r1, changed)
        assert (
            got is not None and got[side_of(path)] and not got["inactive"]
        ), "bgpd holds %s as %s" % (changed, got)

    installed()
    held = bgpd_entry(r1, changed)

    for name in (changed, fresh):
        native_edit_refused(r1, "merge", "/", made(name, path, False), refusal, [ROOT])
    assert word_held(r1, changed, path) == value
    assert word_held(r1, fresh, path) is None

    assert bgpd_entry(r1, fresh) is None
    wait_entry(r1, changed, held)


@pytest.mark.parametrize("name,path,value,refusal", CLAUSES)
def test_word_then_removed(tgen, name, path, value, refusal):
    """An entry created with the word takes the clause, and the removal of
    the word removes it."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    fresh = name + "-FRESH"
    native_edit_ok(r1, "merge", "/", made(fresh, path, value))

    @retry(retry_timeout=30, retry_sleep=0.5)
    def installed():
        got = bgpd_entry(r1, fresh)
        assert got is not None and got[side_of(path)], "bgpd holds %s as %s" % (
            fresh,
            got,
        )

    installed()
    native_edit_ok(r1, "delete", at_statement(fresh, 10) + "/" + path)
    wait_entry(r1, fresh, NO_RULE)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
