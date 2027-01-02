#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
maximum-paths of a family in a model bgpd, seen
in r1's zebra: the next hops of r2's and r3's 10.0.1.0/24 (eBGP, multipath
across neighbor ASes) and of r4's and r5's 10.0.2.0/24 (iBGP).

- ebgp 1, 2 and unset; ibgp 1 and unset.
- ibgp-equal-cluster-length on, off and unset; ibgp removed while
  equal-cluster-length stays: bgpd keeps the flag with the -e maximum
  (the classic unset would clear it), the iBGP multipath is back.
- A tree with 3 paths each under bgpd -e 4 (taken as written) and -e 2
  (2 is used, with a log line where the value is new): the tree is valid
  under either.
- The tree reached live is the one of a cold start (same_tree()), with
  compare-router-id: ebgp 1 then takes r2's path in every start.
"""

import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import edit_ok, edits_ok
from af_lib import BGP, MODULE, bgp_edit
from scalars_lib import (
    EBGP,
    IBGP,
    R2,
    R3,
    R4,
    R5,
    commit,
    family,
    family_lines,
    hops_are,
    lines_are,
    log_length,
    log_since,
    next_hops,
    r2_routes,
    remove,
    restart_bgpd,
    same_tree,
    start,
    up,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

NAMES = ("r1", "r2", "r3", "r4", "r5")
V4 = "address-family ipv4 unicast"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, NAMES)
    yield tgen
    tgen.stop_topology()


def one_hop(router, prefix):
    "A check: the BGP route of prefix in router's zebra has one next hop."

    def check():
        got = next_hops(router, prefix)
        return None if len(got) == 1 else "%s: next hops %s" % (prefix, got)

    return check


def paths(data):
    "data as maximum-paths of IPv4 unicast."
    return family("ipv4-unicast", {"maximum-paths": data})


def test_the_multipaths_come_up(tgen):
    "Unset: both eBGP and both iBGP paths are next hops."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    up(tgen, NAMES)
    r1 = tgen.gears["r1"]
    wait_for(hops_are(r1, EBGP, [R2, R3]), "the eBGP multipath")
    wait_for(hops_are(r1, IBGP, [R4, R5]), "the iBGP multipath")


def test_ebgp_one_two_unset(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit(r1, paths({"ebgp": 1}))
    wait_for(one_hop(r1, EBGP), "ebgp 1")
    wait_for(lines_are(r1, V4, ["maximum-paths 1"], "maximum-paths"), "ebgp 1 in bgpd")
    # the iBGP multipath is the other setting
    wait_for(hops_are(r1, IBGP, [R4, R5]), "ebgp 1 leaves the iBGP multipath")
    commit(r1, paths({"ebgp": 2}))
    wait_for(hops_are(r1, EBGP, [R2, R3]), "ebgp 2")
    wait_for(lines_are(r1, V4, ["maximum-paths 2"], "maximum-paths"), "ebgp 2 in bgpd")
    remove(r1, "ipv4-unicast/maximum-paths/ebgp")
    wait_for(hops_are(r1, EBGP, [R2, R3]), "ebgp unset")
    # unset is -e: the classic writer prints no eBGP line for it
    wait_for(lines_are(r1, V4, [], "maximum-paths"), "ebgp unset in bgpd")


def test_ibgp_one_unset(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit(r1, paths({"ibgp": 1}))
    wait_for(one_hop(r1, IBGP), "ibgp 1")
    wait_for(hops_are(r1, EBGP, [R2, R3]), "ibgp 1 leaves the eBGP multipath")
    wait_for(
        lines_are(r1, V4, ["maximum-paths ibgp 1"], "maximum-paths"), "ibgp 1 in bgpd"
    )
    remove(r1, "ipv4-unicast/maximum-paths/ibgp")
    wait_for(hops_are(r1, IBGP, [R4, R5]), "ibgp unset")
    wait_for(lines_are(r1, V4, [], "maximum-paths"), "ibgp unset in bgpd")


def test_equal_cluster_length_on_off_unset(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit(r1, paths({"ibgp": 1, "ibgp-equal-cluster-length": True}))
    wait_for(
        lines_are(
            r1, V4, ["maximum-paths ibgp 1 equal-cluster-length"], "maximum-paths"
        ),
        "ibgp 1 with equal-cluster-length",
    )
    commit(r1, paths({"ibgp-equal-cluster-length": False}))
    wait_for(lines_are(r1, V4, ["maximum-paths ibgp 1"], "maximum-paths"), "off")
    commit(r1, paths({"ibgp-equal-cluster-length": True}))
    remove(r1, "ipv4-unicast/maximum-paths/ibgp-equal-cluster-length")
    wait_for(lines_are(r1, V4, ["maximum-paths ibgp 1"], "maximum-paths"), "unset")
    remove(r1, "ipv4-unicast/maximum-paths/ibgp")


def test_ibgp_removed_keeps_equal_cluster_length(tgen):
    """ibgp 1 with equal-cluster-length, then ibgp removed: bgpd holds the
    -e maximum with the flag, and both iBGP paths are next hops again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit(r1, paths({"ibgp": 1, "ibgp-equal-cluster-length": True}))
    wait_for(one_hop(r1, IBGP), "ibgp 1")
    remove(r1, "ipv4-unicast/maximum-paths/ibgp")
    wait_for(hops_are(r1, IBGP, [R4, R5]), "ibgp removed: the multipath")

    def kept():
        got = [l for l in family_lines(r1, V4) if l.startswith("maximum-paths")]
        held = (
            re.fullmatch(r"maximum-paths ibgp (\d+) equal-cluster-length", got[0])
            if len(got) == 1
            else None
        )
        if held and held.group(1) != "1":
            return None
        return "bgpd prints %s" % got

    wait_for(kept, "equal-cluster-length kept with the -e maximum")


def observe_paths(tgen):
    "What maximum-paths drives: r1's next hops of both prefixes, r2's routes, bgpd's lines."
    r1 = tgen.gears["r1"]
    return {
        "ebgp": next_hops(r1, EBGP),
        "ibgp": next_hops(r1, IBGP),
        "r2": r2_routes(tgen.gears["r2"], [IBGP]),
        "lines": [l for l in family_lines(r1, V4) if l.startswith("maximum-paths")],
    }


def test_the_same_tree_after_a_cold_start(tgen):
    """ebgp 1, ibgp unset with equal-cluster-length: the same after both
    restarts. Of r2's and r3's equal eBGP paths bgpd takes the older one,
    which depends on the session that came up first after a restart:
    compare-router-id makes it r2's (router ID 10.255.0.2) in every start."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edits_ok(r1, [bgp_edit(r1, {"best-path": {"compare-router-id": True}})])
    commit(r1, paths({"ebgp": 1}))
    wait_for(hops_are(r1, EBGP, [R2]), "ebgp 1: r2's path, the lower router ID")
    same_tree(tgen, lambda: observe_paths(tgen), "maximum-paths", NAMES)
    remove(r1, "ipv4-unicast/maximum-paths")
    edit_ok(r1, "remove", BGP + "/best-path/compare-router-id")
    wait_for(hops_are(r1, EBGP, [R2, R3]), "maximum-paths removed")


CLAMP = (
    "maximum-paths/ebgp 3 is above the paths bgpd was started with (-e 2): 2 is used"
)


def test_a_tree_under_two_maximums(tgen):
    """ebgp 3 and ibgp 3: under -e 4 bgpd holds 3 and logs nothing, under
    -e 2 it holds 2 (the classic writer prints nothing for -e) and logs
    the clamp; the tree is taken under both. The clamp is logged where the
    tree's value is new, not at a commit that leaves it alone."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit(r1, paths({"ebgp": 3, "ibgp": 3}))

    at = log_length(r1)
    restart_bgpd(r1, "--model -e 4")
    wait_for(
        lines_are(r1, V4, ["maximum-paths 3", "maximum-paths ibgp 3"], "maximum-paths"),
        "3 paths under -e 4",
    )
    wait_for(hops_are(r1, EBGP, [R2, R3]), "the eBGP multipath under -e 4")
    assert "is above the paths bgpd was started with" not in log_since(r1, at)

    at = log_length(r1)
    restart_bgpd(r1, "--model -e 2")
    wait_for(lines_are(r1, V4, [], "maximum-paths"), "2 paths under -e 2")
    wait_for(hops_are(r1, EBGP, [R2, R3]), "the eBGP multipath under -e 2")
    wait_for(hops_are(r1, IBGP, [R4, R5]), "the iBGP multipath under -e 2")
    log = log_since(r1, at)
    assert BGP + "/address-family/ipv4-unicast/" + CLAMP in log, log

    # a commit that leaves maximum-paths alone logs no clamp again
    at = log_length(r1)
    commit(r1, family("ipv4-unicast", {"distance": {"external": 30}}))
    wait_for(
        lines_are(r1, V4, ["distance bgp 30 200 200"], "distance"), "distance in bgpd"
    )
    log = log_since(r1, at)
    assert "is above the paths bgpd was started with" not in log, log

    # a changed value of the tree logs its clamp once, the unchanged ibgp none
    at = log_length(r1)
    commit(r1, paths({"ebgp": 5}))
    clamp5 = "maximum-paths/ebgp 5 is above the paths bgpd was started with (-e 2)"

    def logged():
        return None if clamp5 in log_since(r1, at) else "no line: " + clamp5

    wait_for(logged, "the clamp of ebgp 5")
    log = log_since(r1, at)
    assert log.count("is above the paths bgpd was started with") == 1, log
    wait_for(lines_are(r1, V4, [], "maximum-paths"), "ebgp 5 under -e 2")
    remove(r1, "ipv4-unicast/distance")

    restart_bgpd(r1, "--model")
    remove(r1, "ipv4-unicast/maximum-paths")
    wait_for(lines_are(r1, V4, [], "maximum-paths"), "maximum-paths removed")
