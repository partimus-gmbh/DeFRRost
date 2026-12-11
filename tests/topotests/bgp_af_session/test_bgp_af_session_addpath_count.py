# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A changed number of best-selected paths, the addpath type kept, acts on
the session without a reset.

r3, r4 and r5 (AS 65003 to 65005) each send r1 (AS 65001) 10.99.0.0/24:
three paths. r1 sends to the members r2 and r6 of its group PG the best
path and one more (addpath-tx-best-selected 1 for PG). Nothing else
changes in the RIB.

- r2's own number 2: r2 gets the third path, the two it had keep their
  path ids; r6 gets no UPDATE.
- r2's own number 1 again: r2 has the first two paths again, the third
  withdrawn; r6 gets no UPDATE.
- r2's own number 3, then PG's number 2: r6, which holds PG's old number,
  gets the third path; r2 (its own number) gets no UPDATE.
- PG's number 1 again: r6 has its first two paths again; r2 untouched.
No session is reset (r2's and r6's sessions established once).
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from session import (
    af_delete,
    af_merge,
    configure,
    established,
    start,
    stat,
    vtysh_json,
    wait_for,
)

pytestmark = [pytest.mark.bgpd]

PREFIX = "10.99.0.0/24"
RECEIVERS = {"r2": "10.0.3.2", "r6": "10.0.3.6"}

# The paths of each receiver after the first convergence, {AS path: path id}.
FIRST = {}


@pytest.fixture(scope="module")
def tgen(request):
    "r1 to r6 on one switch, each with its configuration of addpath_count/."
    tgen = start(request, "addpath_count", ("r1", "r2", "r3", "r4", "r5", "r6"))
    yield tgen
    tgen.stop_topology()


def paths_at(tgen, name):
    "The paths of the prefix at receiver name, {AS path: received path id}."
    route = vtysh_json(tgen.gears[name], "show bgp ipv4 unicast %s json" % PREFIX)
    return {
        path.get("aspath", {}).get("string"): path.get("addpathRxId")
        for path in route.get("paths", [])
    }


def updates_at(tgen, name):
    "How many UPDATEs receiver name got from r1."
    return stat(tgen.gears[name], "10.0.3.1", "updatesRecv")


def established_at(tgen, name):
    "How often receiver name's session with r1 came up."
    return stat(tgen.gears[name], "10.0.3.1", "connectionsEstablished")


def paths_are(tgen, name, count, keep):
    """A check: receiver name has count paths, those of keep ({AS path: id})
    among them with their ids."""

    def check():
        got = paths_at(tgen, name)
        if len(got) != count:
            return "%s has %d paths: %s" % (name, len(got), got)
        for aspath, path_id in keep.items():
            if got.get(aspath) != path_id:
                return "%s: %s has id %s, not %s" % (
                    name,
                    aspath,
                    got.get(aspath),
                    path_id,
                )
        return None

    return check


def r1_best_selected(tgen, peer, count):
    "r1 sends peer the best path and count next best in IPv4 unicast."
    addpath = {"send": "best-selected", "best-selected-count": count}
    configure(tgen.gears["r1"], af_merge(peer, "ipv4-unicast", {"addpath": addpath}))


def test_converged(tgen):
    "r2 and r6 have two of the three paths, each with an id."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for name, address in RECEIVERS.items():
        wait_for(established(tgen.gears["r1"], address), "r1's session with " + name)
    for address in ("10.0.3.3", "10.0.3.4", "10.0.3.5"):
        wait_for(established(tgen.gears["r1"], address), "r1's session " + address)

    def three_at_r1():
        route = vtysh_json(tgen.gears["r1"], "show bgp ipv4 unicast %s json" % PREFIX)
        if len(route.get("paths", [])) != 3:
            return "r1 has %d paths" % len(route.get("paths", []))
        return None

    wait_for(three_at_r1, "the three paths at r1")
    for name in RECEIVERS:
        wait_for(paths_are(tgen, name, 2, {}), "two paths at " + name)
        FIRST[name] = paths_at(tgen, name)
        assert None not in FIRST[name].values(), "%s: no path id" % FIRST[name]
    assert FIRST["r2"].keys() == FIRST["r6"].keys(), "other paths: %s" % FIRST


def test_member_grows(tgen):
    "r2's own number 2: three paths, the two old ids kept; r6 untouched."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r6_before = updates_at(tgen, "r6")
    r1_best_selected(tgen, "10.0.3.2", 2)
    wait_for(paths_are(tgen, "r2", 3, FIRST["r2"]), "r2 grown")
    assert paths_at(tgen, "r6") == FIRST["r6"], "r6's paths changed"
    assert updates_at(tgen, "r6") == r6_before, "an UPDATE to r6"


def test_member_shrinks(tgen):
    "r2's own number 1 again: the first two paths again; r6 untouched."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r6_before = updates_at(tgen, "r6")
    r1_best_selected(tgen, "10.0.3.2", 1)
    wait_for(paths_are(tgen, "r2", 2, FIRST["r2"]), "r2 shrunk")
    assert paths_at(tgen, "r6") == FIRST["r6"], "r6's paths changed"
    assert updates_at(tgen, "r6") == r6_before, "an UPDATE to r6"


def test_group_grows(tgen):
    "r2's own number 3, PG's number 2: r6 grows, r2 untouched."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1_best_selected(tgen, "10.0.3.2", 3)
    wait_for(paths_are(tgen, "r2", 3, FIRST["r2"]), "r2 with its own number 3")
    r2_paths = paths_at(tgen, "r2")
    r2_before = updates_at(tgen, "r2")
    r1_best_selected(tgen, "PG", 2)
    wait_for(paths_are(tgen, "r6", 3, FIRST["r6"]), "r6 grown with PG")
    assert paths_at(tgen, "r2") == r2_paths, "r2's paths changed"
    assert updates_at(tgen, "r2") == r2_before, "an UPDATE to r2"


def test_group_shrinks(tgen):
    "PG's number 1 again: r6 has its first two paths again; r2 untouched."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2_paths = paths_at(tgen, "r2")
    r2_before = updates_at(tgen, "r2")
    r1_best_selected(tgen, "PG", 1)
    wait_for(paths_are(tgen, "r6", 2, FIRST["r6"]), "r6 shrunk with PG")
    assert paths_at(tgen, "r2") == r2_paths, "r2's paths changed"
    assert updates_at(tgen, "r2") == r2_before, "an UPDATE to r2"


def test_no_reset(tgen):
    "No session of a receiver was reset."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for name in RECEIVERS:
        assert established_at(tgen, name) == 1, "%s's session reset" % name
