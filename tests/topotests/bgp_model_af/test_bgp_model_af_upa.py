#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The global unreachable prefix announcement (UPA) of a family in a model
bgpd. r3 announces 10.0.5.0/24 to 10.0.7.0/24
and withdraws them: with originate-for-all-prefixes r1 originates a UPA
path for each prefix that became unreachable.

The UPA paths are read in r1's BGP table: r2 would get them only as a
neighbor with upa, a neighbor family leaf that is not built.

- originate-for-all-prefixes true: three UPA paths without the D-bit.
- maximum-routes 1 while on: one UPA path at once (the classic setter
  waits for the next origination).
- drop true: the D-bit; false and unset: none.
- maximum-routes unset, originate false and unset: no UPA.
- The tree reached live is the one of a cold start (same_tree()): bgpd's
  state, the unreachable prefixes are gone with a restart.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import config
from scalars_lib import (
    UNREACHABLE,
    bgp_paths,
    commit,
    family,
    family_lines,
    lines_are,
    remove,
    same_tree,
    start,
    up,
    upa_paths,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

NAMES = ("r1", "r2", "r3")
V4 = "address-family ipv4 unicast"
DROP = "upa:10.255.0.1:drop"
NO_DROP = "upa:10.255.0.1:no-drop"
UPA = "ipv4-unicast/unreachable-prefix-announcement"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, NAMES)
    yield tgen
    tgen.stop_topology()


def upa(data):
    return family("ipv4-unicast", {"unreachable-prefix-announcement": data})


def r3_announces(tgen, announce):
    "r3 announces the three prefixes (announce) or withdraws them."
    lines = "".join(
        "%snetwork %s\n" % ("" if announce else "no ", prefix) for prefix in UNREACHABLE
    )
    config(
        tgen.gears["r3"],
        "configure terminal\nrouter bgp 65003\naddress-family ipv4 unicast\n" + lines,
    )


def r1_reachable(tgen):
    "A check: r1 has r3's route of each prefix."

    def check():
        r1 = tgen.gears["r1"]
        missing = [
            prefix
            for prefix in UNREACHABLE
            if not any(
                "65003" in path.get("aspath", {}).get("string", "")
                for path in bgp_paths(r1, prefix)
            )
        ]
        return "r1 has no route of r3 for %s" % missing if missing else None

    return check


def upas_are(tgen, count, mark):
    "A check: r1 has count UPA paths of the prefixes, each with mark."

    def check():
        got = upa_paths(tgen.gears["r1"], UNREACHABLE)
        if len(got) == count and all(word == mark for word in got.values()):
            return None
        return "r1's UPA paths: %s, not %s with %s" % (got, count, mark)

    return check


def unreachable_again(tgen):
    "r3 announces the prefixes, r1 has them, r3 withdraws them."
    r3_announces(tgen, True)
    wait_for(r1_reachable(tgen), "r3's routes at r1")
    r3_announces(tgen, False)


def test_the_sessions_come_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    up(tgen, NAMES)
    wait_for(r1_reachable(tgen), "r3's routes at r1")


def test_originate_then_maximum_lowered(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit(r1, upa({"originate-for-all-prefixes": True}))
    wait_for(lines_are(r1, V4, ["upa originate-all"], "upa"), "on in bgpd")
    r3_announces(tgen, False)
    wait_for(upas_are(tgen, 3, NO_DROP), "a UPA path for each prefix")
    commit(r1, upa({"maximum-routes": 1}))
    wait_for(upas_are(tgen, 1, NO_DROP), "maximum-routes 1 at once")
    wait_for(
        lines_are(r1, V4, ["upa originate-all", "upa max-routes 1"], "upa"),
        "maximum-routes in bgpd",
    )


def test_drop_on_off_unset(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit(r1, upa({"drop": True}))
    wait_for(upas_are(tgen, 1, DROP), "drop true: the D-bit")
    commit(r1, upa({"drop": False}))
    wait_for(upas_are(tgen, 1, NO_DROP), "drop false")
    wait_for(
        lines_are(r1, V4, ["upa originate-all", "upa max-routes 1"], "upa"),
        "drop false in bgpd",
    )
    commit(r1, upa({"drop": True}))
    wait_for(upas_are(tgen, 1, DROP), "drop true again")
    remove(r1, UPA + "/drop")
    wait_for(upas_are(tgen, 1, NO_DROP), "drop unset")


def test_maximum_unset_and_originate_off(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    remove(r1, UPA + "/maximum-routes")
    wait_for(lines_are(r1, V4, ["upa originate-all"], "upa"), "maximum-routes unset")
    unreachable_again(tgen)
    wait_for(upas_are(tgen, 3, NO_DROP), "no limit: a UPA path for each prefix")

    commit(r1, upa({"originate-for-all-prefixes": False}))
    wait_for(upas_are(tgen, 0, NO_DROP), "originate false: no UPA")
    wait_for(lines_are(r1, V4, [], "upa"), "originate false in bgpd")

    commit(r1, upa({"originate-for-all-prefixes": True}))
    unreachable_again(tgen)
    wait_for(upas_are(tgen, 3, NO_DROP), "originate true again")
    remove(r1, UPA + "/originate-for-all-prefixes")
    wait_for(upas_are(tgen, 0, NO_DROP), "originate unset: no UPA")
    wait_for(lines_are(r1, V4, [], "upa"), "originate unset in bgpd")


def test_on_with_drop_and_maximum_in_one_commit(tgen):
    "All three in one commit: the first origination has both."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit(
        r1,
        upa({"originate-for-all-prefixes": True, "drop": True, "maximum-routes": 2}),
    )
    unreachable_again(tgen)
    wait_for(upas_are(tgen, 2, DROP), "two UPA paths with the D-bit")


def test_the_same_tree_after_a_cold_start(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    lines = ["upa originate-all", "upa drop", "upa max-routes 2"]
    wait_for(lines_are(r1, V4, lines, "upa"), "the UPA of the tree in bgpd")

    def observe():
        return [l for l in family_lines(r1, V4) if l.startswith("upa")]

    same_tree(tgen, observe, "the global UPA", NAMES)
    # a new bgpd originates with the tree's values
    unreachable_again(tgen)
    wait_for(upas_are(tgen, 2, DROP), "two UPA paths with the D-bit after the restarts")
