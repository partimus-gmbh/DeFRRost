#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Deterministic MED and its users, addpath send best-per-neighbor-as.

r2 (AS 65002) is passive toward r1. r1 writes
best-path/med/deterministic true and sends r2 the best path per AS in
IPv4 unicast.

- One commit removes r2's addpath and sets deterministic false: accepted;
  r1 runs without both; r2 gets one Cease (the send type left the OPEN).
  A bgpd that refuses the commit by its check of the running instance
  (the old user is still there) fails it, where mgmtd alone takes it.
- One commit removes the neighbor r2 and sets deterministic false:
  accepted, r1 runs without both, r2 gets the Cease "peer de-configured".
- The same commit with bgpd stopped: mgmtd takes it, bgpd started on it
  runs without both.
- best-per-neighbor-as without deterministic written true is refused, with
  bgpd running and stopped, and under the profile datacenter, whose
  deterministic MED is true: the next profile change would take it from
  under the neighbor.
- The tree with both from a cold start (same_tree()).
"""

import copy
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import config_loads_ok, edit_ok, edit_refused
from neighbor_af_lib import (
    BGP,
    MODULE,
    PASSIVE,
    R1,
    R2,
    after_change,
    backend,
    established,
    family_lines,
    loads_ok,
    log_length,
    log_since,
    no_reset_beyond_the_plan,
    peer,
    put,
    same_tree,
    session,
    start,
    state_text,
    tree_of,
    wait_for,
)

# the profile of defaults
PROFILE_ROOT = "/frr-defaults:defaults"
DATACENTER = {"frr-defaults:defaults": {"profile": "frr-defaults:datacenter"}}

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

V4 = "address-family ipv4 unicast"
PER_AS = "neighbor %s addpath-tx-bestpath-per-AS" % R2
ADDPATH = "neighbor %s addpath" % R2
MED = "bgp deterministic-med"
UNCONFIG = "received from neighbor %s 6/3" % R1
REFUSED = (
    "l3vpn default: neighbor 192.0.2.2: address-family/ipv4-unicast/addpath/send "
    "best-per-neighbor-as needs best-path/med/deterministic written true in the "
    "instance: bgpd sends the best path per AS only with deterministic MED"
)


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def tree(med, send=None, with_r2=True):
    """r1's tree: deterministic MED med (None: not written), r2 with the
    addpath send type send in IPv4 unicast (None: none), or no r2."""
    neighbors = []
    if with_r2:
        entry = {"address": R2, "remote-as": 65002}
        if send:
            entry["address-family"] = {"ipv4-unicast": {"addpath": {"send": send}}}
        neighbors.append(entry)
    result = tree_of(neighbors)
    if med is not None:
        result["best-path"] = {"med": {"deterministic": med}}
    return result


def instance_lines(router):
    """The lines of r1's instance outside its address-family blocks in what
    bgpd runs with, stripped."""
    lines = state_text(router).splitlines()
    if "router bgp 65001" not in lines:
        return []
    block, inside = [], False
    for line in lines[lines.index("router bgp 65001") + 1 :]:
        if line == "exit":
            break
        if line.strip().startswith("address-family "):
            inside = True
        elif line.strip() == "exit-address-family":
            inside = False
        elif not inside:
            block.append(line.strip())
    return block


def runs(r1, med, per_as):
    """A check: bgpd runs with deterministic MED med and with r2's
    best-per-neighbor-as per_as (no other addpath line)."""

    def check():
        got_med = MED in instance_lines(r1)
        got = [line for line in family_lines(r1, V4) if line.startswith(ADDPATH)]
        want = [PER_AS] if per_as else []
        if got_med == med and got == want:
            return None
        return "deterministic MED %s, addpath %s; not %s, %s" % (
            got_med,
            got,
            med,
            want,
        )

    return check


def both(r1, r2):
    "r1 with deterministic MED and r2's best-per-neighbor-as, the session up."
    put(r1, tree(True, "best-per-neighbor-as"))
    wait_for(established(r2, R1), "r2 never reached r1")
    wait_for(runs(r1, True, True), "deterministic MED with its user")


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    wait_for(backend(r1), "bgpd is no backend of mgmtd")
    peer(r2, 65002, R1, PASSIVE)
    both(r1, r2)


def test_user_and_med_go_in_one_commit(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)
    put(r1, tree(False))
    wait_for(runs(r1, False, False), "deterministic MED or its user still in bgpd")
    after_change(r2, R1, before, True)


def test_neighbor_and_med_go_in_one_commit(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    both(r1, r2)
    at = log_length(r2)
    put(r1, tree(False, with_r2=False))
    wait_for(runs(r1, False, False), "deterministic MED still in bgpd")

    def one_cease():
        got = [line for line in log_since(r2, at) if UNCONFIG in line]
        return None if len(got) == 1 else "r2 logged %s" % got

    wait_for(one_cease, "not one Cease peer de-configured at r2")


def test_the_commit_with_bgpd_stopped(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    both(r1, r2)
    r1.net.killRouterDaemons(["bgpd"])
    wait_for(backend(r1, present=False), "bgpd did not stop")
    edit_ok(r1, "replace", BGP, {MODULE: tree(False)})
    r1.net.startRouterDaemons(["bgpd"])
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd did not come back")
    wait_for(established(r2, R1), "r2 did not come back")
    wait_for(runs(r1, False, False), "bgpd started with deterministic MED or its user")


def refused_edit(r1, med):
    "The edit of r2's best-per-neighbor-as with deterministic med is refused."
    data = {MODULE: copy.deepcopy(tree(med, "best-per-neighbor-as"))}

    def unchanged():
        lines = family_lines(r1, V4)
        assert PER_AS not in lines, lines

    return data, unchanged


def test_refused_without_med_written(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    put(r1, tree(None))
    wait_for(established(r2, R1), "r2 never reached r1")
    for med in (None, False):
        data, unchanged = refused_edit(r1, med)
        edit_refused(r1, "replace", BGP, data, REFUSED, BGP, unchanged)

    # under datacenter deterministic MED is true unless written: still refused
    edit_ok(r1, "merge", PROFILE_ROOT, DATACENTER)
    try:
        data, unchanged = refused_edit(r1, None)
        edit_refused(r1, "replace", BGP, data, REFUSED, BGP, unchanged)
    finally:
        edit_ok(r1, "delete", PROFILE_ROOT + "/profile")

    # the same refusal from mgmtd alone, with bgpd stopped
    r1.net.killRouterDaemons(["bgpd"])
    wait_for(backend(r1, present=False), "bgpd did not stop")
    data, _ = refused_edit(r1, None)
    edit_refused(r1, "replace", BGP, data, REFUSED, BGP)
    r1.net.startRouterDaemons(["bgpd"])
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd did not come back")
    wait_for(established(r2, R1), "r2 did not come back")


def test_cold_start(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    both(r1, r2)

    def observe():
        return {
            "med": MED in instance_lines(r1),
            "addpath": [
                line for line in family_lines(r1, V4) if line.startswith(ADDPATH)
            ],
            "r2": established(r2, R1)(),
        }

    same_tree(tgen, observe, "deterministic MED with its user", (("r2", R1),))


def test_no_reset_beyond_the_plan(tgen):
    "Every reset a setter of the commits recorded was planned (bgp_session_hold.c)."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    no_reset_beyond_the_plan(tgen.gears["r1"])
