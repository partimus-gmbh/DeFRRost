#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The aggregates of an instance in a model bgpd.
r4 announces 10.40.1.0/24 and 10.40.2.0/24; r1 aggregates them in
10.40.0.0/16 and sends to r2, where the promise shows.

- A bare aggregate: r2 has it (AS path 65001, ORIGIN IGP) and both
  specifics.
- summary-only true: the specifics are gone at r2; false and unset: back.
- as-set true: the aggregate's AS path at r2 carries r4's AS; false and
  unset: 65001 alone. Both specifics have the AS path 65004, and
  aspath_aggregate() keeps a leading part the paths share as a sequence:
  the result is 65004, not the set {65004}.
- origin egp: ORIGIN EGP at r2; unset: from the specifics again.
- matching-med-only on, off, unset: in what bgpd runs with (r4's routes
  have one MED, so nothing shows at r2).
- The aggregate removed: r2 has the specifics only.
- UPA of the aggregate (the neighbor leaf upa is not built, so the UPA
  paths are read in r1's table): enabled, a withdrawn specific gets a UPA
  path; drop true: the D-bit; enabled false and unset: none.
- One commit removes r1's network 10.70.0.0/16 and adds an aggregate of
  the same prefix (origin egp, over r1's network 10.70.1.0/24): r2 has the
  aggregate alone.
- The tree reached live is the one of a cold start (same_tree()).
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import config, vtysh_lines, vtysh_ok
from af_lib import BGP, MODULE
from lists_lib import R4_PREFIXES, TOPOLOGY, paths, r2_has, r2_has_is, start, up
from scalars_lib import (
    commit,
    family,
    family_lines,
    lines_are,
    remove,
    same_tree,
    upa_paths,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

NAMES = ("r1", "r2", "r4")
V4 = "address-family ipv4 unicast"
AGGREGATE = "10.40.0.0/16"
AGGREGATE_PATH = "ipv4-unicast/aggregate[prefix='%s']" % AGGREGATE
SPECIFIC = ("65001 65004", 0, "IGP")
# the aggregate with as-set: the AS path both specifics share, as a sequence
AS_SET_PATH = "65001 65004"
DROP = "upa:10.255.0.1:drop"
NO_DROP = "upa:10.255.0.1:no-drop"
# the network and the aggregate of one prefix, and the network below it
SAME = "10.70.0.0/16"
BELOW = "10.70.1.0/24"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, NAMES)
    yield tgen
    tgen.stop_topology()


def aggregate(data):
    "data as the aggregate entry of AGGREGATE."
    entry = {"prefix": AGGREGATE}
    entry.update(data)
    return family("ipv4-unicast", {"aggregate": [entry]})


def at_r2(aggregate_path, specifics):
    """What r2 has from r1: the aggregate with aggregate_path (AS path,
    ORIGIN), None for none, and the specifics or not."""
    want = {AGGREGATE: []}
    if aggregate_path:
        want[AGGREGATE] = [(aggregate_path[0], 0, aggregate_path[1])]
    for prefix in R4_PREFIXES:
        want[prefix] = [SPECIFIC] if specifics else []
    return want


def aggregate_line(r1, want):
    "A check: bgpd runs with the aggregate line want (None: none)."
    return lines_are(r1, V4, [want] if want else [], "aggregate-address")


def r4_announces(tgen, prefix, announce):
    "r4 announces prefix (announce) or withdraws it."
    config(
        tgen.gears["r4"],
        "configure terminal\nrouter bgp 65004\naddress-family ipv4 unicast\n"
        "%snetwork %s\n" % ("" if announce else "no ", prefix),
    )


def r1_has_r4(tgen, prefix):
    "A check: r1 has r4's route of prefix."

    def check():
        got = [
            path
            for path in paths(tgen.gears["r1"], "ipv4 unicast", prefix)
            if "65004" in path.get("aspath", {}).get("string", "")
        ]
        return None if got else "r1 has no route of r4 for %s" % prefix

    return check


def unreachable_again(tgen, prefixes=(R4_PREFIXES[1],)):
    "r4 announces prefixes (default 10.40.2.0/24), r1 has them, r4 withdraws them."
    for prefix in prefixes:
        r4_announces(tgen, prefix, True)
    for prefix in prefixes:
        wait_for(r1_has_r4(tgen, prefix), "r4's route at r1")
    for prefix in prefixes:
        r4_announces(tgen, prefix, False)


def upas_are(tgen, want):
    "A check: r1's UPA paths of r4's prefixes are want ({prefix: mark})."

    def check():
        got = upa_paths(tgen.gears["r1"], R4_PREFIXES)
        return None if got == want else "r1's UPA paths: %s, not %s" % (got, want)

    return check


def one_commit(router, edits):
    """The edits (op, xpath, data or None) in one commit of an exclusive
    session: it must succeed."""
    lines = ["/!md-cli", "edit-config exclusive"]
    for op, xpath, data in edits:
        line = "edit %s %s" % (op, xpath)
        if data is not None:
            line += " " + json.dumps(data, separators=(",", ":"))
        lines.append(line)
    lines += ["commit", "quit-config"]
    status, out = vtysh_lines(router, lines)
    vtysh_ok(router, "one commit of %s" % edits, status, out)
    assert "error" not in out.lower(), out


def test_the_sessions_come_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    up(tgen, NAMES)
    wait_for(r2_has_is(tgen.gears["r2"], at_r2(None, True)), "r4's routes at r2")


def test_bare_aggregate(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(r1, aggregate({}))
    wait_for(r2_has_is(r2, at_r2(("65001", "IGP"), True)), "the aggregate at r2")
    wait_for(aggregate_line(r1, "aggregate-address %s" % AGGREGATE), "in bgpd")


def test_summary_only_on_off_unset(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(r1, aggregate({"summary-only": True}))
    wait_for(
        r2_has_is(r2, at_r2(("65001", "IGP"), False)), "summary-only: no specifics"
    )
    wait_for(
        aggregate_line(r1, "aggregate-address %s summary-only" % AGGREGATE), "in bgpd"
    )
    commit(r1, aggregate({"summary-only": False}))
    wait_for(r2_has_is(r2, at_r2(("65001", "IGP"), True)), "summary-only false")
    commit(r1, aggregate({"summary-only": True}))
    wait_for(r2_has_is(r2, at_r2(("65001", "IGP"), False)), "summary-only true again")
    remove(r1, AGGREGATE_PATH + "/summary-only")
    wait_for(r2_has_is(r2, at_r2(("65001", "IGP"), True)), "summary-only unset")


def test_as_set_on_off_unset(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(r1, aggregate({"as-set": True}))
    wait_for(r2_has_is(r2, at_r2((AS_SET_PATH, "IGP"), True)), "as-set at r2")
    wait_for(aggregate_line(r1, "aggregate-address %s as-set" % AGGREGATE), "in bgpd")
    commit(r1, aggregate({"as-set": False}))
    wait_for(r2_has_is(r2, at_r2(("65001", "IGP"), True)), "as-set false")
    commit(r1, aggregate({"as-set": True, "summary-only": True}))
    wait_for(
        r2_has_is(r2, at_r2((AS_SET_PATH, "IGP"), False)),
        "as-set and summary-only changed in one commit",
    )
    remove(r1, AGGREGATE_PATH + "/as-set")
    remove(r1, AGGREGATE_PATH + "/summary-only")
    wait_for(r2_has_is(r2, at_r2(("65001", "IGP"), True)), "as-set unset")


def test_origin_set_unset(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(r1, aggregate({"origin": "egp"}))
    wait_for(r2_has_is(r2, at_r2(("65001", "EGP"), True)), "origin egp at r2")
    commit(r1, aggregate({"origin": "incomplete"}))
    wait_for(r2_has_is(r2, at_r2(("65001", "incomplete"), True)), "origin incomplete")
    remove(r1, AGGREGATE_PATH + "/origin")
    wait_for(r2_has_is(r2, at_r2(("65001", "IGP"), True)), "origin unset")


def test_matching_med_only_on_off_unset(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    line = "aggregate-address %s" % AGGREGATE
    commit(r1, aggregate({"matching-med-only": True}))
    wait_for(aggregate_line(r1, line + " matching-MED-only"), "on in bgpd")
    commit(r1, aggregate({"matching-med-only": False}))
    wait_for(aggregate_line(r1, line), "off in bgpd")
    commit(r1, aggregate({"matching-med-only": True}))
    wait_for(aggregate_line(r1, line + " matching-MED-only"), "on again")
    remove(r1, AGGREGATE_PATH + "/matching-med-only")
    wait_for(aggregate_line(r1, line), "unset in bgpd")


def test_aggregate_removed(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    remove(r1, AGGREGATE_PATH)
    wait_for(r2_has_is(r2, at_r2(None, True)), "the aggregate removed")
    wait_for(aggregate_line(r1, None), "gone from bgpd")


def upa(data):
    return aggregate({"unreachable-prefix-announcement": data})


def test_aggregate_upa(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit(r1, upa({"enabled": True}))
    wait_for(aggregate_line(r1, "aggregate-address %s upa" % AGGREGATE), "upa in bgpd")
    r4_announces(tgen, R4_PREFIXES[1], False)
    wait_for(upas_are(tgen, {R4_PREFIXES[1]: NO_DROP}), "a UPA path, no D-bit")

    commit(r1, upa({"drop": True}))
    unreachable_again(tgen)
    wait_for(upas_are(tgen, {R4_PREFIXES[1]: DROP}), "drop: the D-bit")
    commit(r1, upa({"drop": False}))
    unreachable_again(tgen)
    wait_for(upas_are(tgen, {R4_PREFIXES[1]: NO_DROP}), "drop false")
    commit(r1, upa({"drop": True}))
    unreachable_again(tgen)
    wait_for(upas_are(tgen, {R4_PREFIXES[1]: DROP}), "drop true again")
    remove(r1, AGGREGATE_PATH + "/unreachable-prefix-announcement/drop")
    unreachable_again(tgen)
    wait_for(upas_are(tgen, {R4_PREFIXES[1]: NO_DROP}), "drop unset")

    # both specifics unreachable, at most one announcement
    commit(r1, upa({"maximum-routes": 1}))
    wait_for(
        aggregate_line(r1, "aggregate-address %s upa max-routes 1" % AGGREGATE),
        "max-routes 1 in bgpd",
    )
    unreachable_again(tgen, R4_PREFIXES)

    def one_of_two():
        got = upa_paths(tgen.gears["r1"], R4_PREFIXES)
        if len(got) == 1 and list(got.values()) == [NO_DROP]:
            return None
        return "r1's UPA paths: %s, not one" % got

    wait_for(one_of_two, "maximum-routes 1: one UPA path")
    remove(r1, AGGREGATE_PATH + "/unreachable-prefix-announcement/maximum-routes")
    unreachable_again(tgen, R4_PREFIXES)
    wait_for(
        upas_are(tgen, {prefix: NO_DROP for prefix in R4_PREFIXES}),
        "maximum-routes unset: both",
    )
    r4_announces(tgen, R4_PREFIXES[0], True)
    unreachable_again(tgen)

    commit(r1, upa({"enabled": False}))
    wait_for(upas_are(tgen, {}), "enabled false: no UPA")
    wait_for(aggregate_line(r1, "aggregate-address %s" % AGGREGATE), "off in bgpd")
    commit(r1, upa({"enabled": True}))
    unreachable_again(tgen)
    wait_for(upas_are(tgen, {R4_PREFIXES[1]: NO_DROP}), "enabled again")
    remove(r1, AGGREGATE_PATH + "/unreachable-prefix-announcement/enabled")
    wait_for(upas_are(tgen, {}), "enabled unset: no UPA")
    remove(r1, AGGREGATE_PATH)
    r4_announces(tgen, R4_PREFIXES[1], True)
    wait_for(r2_has_is(tgen.gears["r2"], at_r2(None, True)), "r4's routes again")


def test_network_out_aggregate_in_one_commit(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(
        r1,
        family("ipv4-unicast", {"network": [{"prefix": SAME}, {"prefix": BELOW}]}),
    )
    wait_for(
        r2_has_is(r2, {SAME: [("65001", 0, "IGP")], BELOW: [("65001", 0, "IGP")]}),
        "r1's two networks at r2",
    )
    one_commit(
        r1,
        [
            (
                "remove",
                BGP + "/address-family/ipv4-unicast/network[prefix='%s']" % SAME,
                None,
            ),
            (
                "merge",
                BGP,
                {
                    MODULE: family(
                        "ipv4-unicast",
                        {"aggregate": [{"prefix": SAME, "origin": "egp"}]},
                    )
                },
            ),
        ],
    )
    wait_for(
        r2_has_is(r2, {SAME: [("65001", 0, "EGP")], BELOW: [("65001", 0, "IGP")]}),
        "the aggregate in place of the network",
    )
    wait_for(
        lines_are(r1, V4, ["network %s" % BELOW], "network"), "one network in bgpd"
    )


def test_the_same_tree_after_a_cold_start(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(r1, aggregate({"as-set": True, "summary-only": True}))
    wait_for(r2_has_is(r2, at_r2((AS_SET_PATH, "IGP"), False)), "the aggregate")

    def observe():
        return {
            "bgpd": [
                l
                for l in family_lines(r1, V4)
                if l.startswith("aggregate-address") or l.startswith("network")
            ],
            "r2": r2_has(r2, [AGGREGATE, SAME, BELOW] + R4_PREFIXES),
        }

    same_tree(tgen, observe, "the aggregates", NAMES, topology=TOPOLOGY)
