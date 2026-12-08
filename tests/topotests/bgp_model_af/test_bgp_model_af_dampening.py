#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Dampening of a family in a model bgpd. r3
flaps 10.0.3.0/24 toward r1, which sends it on to r2.

- enabled with half-life 5, reuse 1000, suppress 1500, max 20 minutes: two
  withdrawals (1000 each) suppress the route at r1, so r2 does not get it
  again; r2 (classic, no dampening) suppresses nothing itself.
- The parameters changed in place: bgpd replaces them as the classic
  command does (the damping state goes, r2 gets the route again).
- enabled false, unset, and true with the thresholds unset (the classic
  defaults).
- A suppress-threshold below the reuse-threshold is refused by the shared
  rules, with bgpd running and with bgpd stopped.
- The tree reached live is the one of a cold start (same_tree()): bgpd's
  state, the flaps are gone with a restart.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from af_lib import BGP, MODULE, backend, state_text
from lib.mgmt_edit import config, config_loads_ok, edit_refused
from scalars_lib import (
    FLAP,
    bgp_paths,
    commit,
    family,
    family_lines,
    lines_are,
    remove,
    same_tree,
    start,
    up,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

NAMES = ("r1", "r2", "r3")
V4 = "address-family ipv4 unicast"
PARAMS = {
    "enabled": True,
    "half-life": 5,
    "reuse-threshold": 1000,
    "suppress-threshold": 1500,
    "max-suppress-time": 20,
}
REFUSED = (
    "/frr-bgp:bgp/address-family/ipv4-unicast/dampening: "
    "suppress-threshold 700 is below reuse-threshold 800"
)


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, NAMES)
    yield tgen
    tgen.stop_topology()


def dampening(data):
    return family("ipv4-unicast", {"dampening": data})


def r3_announces(tgen, announce):
    "r3 announces the flapping prefix (announce) or withdraws it."
    config(
        tgen.gears["r3"],
        "configure terminal\nrouter bgp 65003\naddress-family ipv4 unicast\n"
        "%snetwork %s\n" % ("" if announce else "no ", FLAP),
    )


def r1_state(tgen):
    """r1's path of the flapping prefix from r3: "damped" (suppressed by
    dampening), "history" (withdrawn, kept by dampening), "valid", or None."""
    for path in bgp_paths(tgen.gears["r1"], FLAP):
        if path.get("dampeningSuppressed"):
            return "damped"
        if path.get("dampeningHistoryEntry"):
            return "history"
        if path.get("valid"):
            return "valid"
    return None


def r1_is(tgen, want):
    def check():
        got = r1_state(tgen)
        return None if got in want else "r1's path of %s is %s" % (FLAP, got)

    return check


def r2_has(tgen, want):
    "A check: r2 has the flapping prefix (want True) or not."

    def check():
        got = bool(bgp_paths(tgen.gears["r2"], FLAP))
        return None if got == want else "r2 has %s: %s" % (FLAP, got)

    return check


def flap(tgen):
    "r3 withdraws the prefix and announces it again; r1 sees each."
    r3_announces(tgen, False)
    wait_for(r1_is(tgen, ("history", None)), "the withdrawal at r1")
    r3_announces(tgen, True)
    wait_for(r1_is(tgen, ("valid", "damped")), "the announcement at r1")


def test_the_sessions_come_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    up(tgen, NAMES)
    wait_for(r2_has(tgen, True), "r3's route at r2")


def test_a_flap_suppressed_at_r1(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit(r1, dampening(PARAMS))
    wait_for(
        lines_are(r1, V4, ["bgp dampening 5 1000 1500 20"], "bgp dampening"),
        "dampening in bgpd",
    )
    flap(tgen)
    flap(tgen)
    wait_for(r1_is(tgen, ("damped",)), "the route suppressed at r1")
    wait_for(r2_has(tgen, False), "r2 without the suppressed route")
    # r2 itself dampens nothing
    assert "dampening" not in tgen.gears["r2"].vtysh_cmd("show running-config")


def test_the_parameters_changed_in_place(tgen):
    """half-life 6: bgpd replaces the parameters, the damping state goes
    with the old ones (as the classic command), r2 gets the route again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit(r1, dampening({"half-life": 6}))
    wait_for(
        lines_are(r1, V4, ["bgp dampening 6 1000 1500 20"], "bgp dampening"),
        "the new parameters in bgpd",
    )
    wait_for(r1_is(tgen, ("valid",)), "the route reused at r1")
    wait_for(r2_has(tgen, True), "r3's route at r2 again")


def test_enabled_off_unset_and_defaults(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit(r1, dampening({"enabled": False}))
    wait_for(lines_are(r1, V4, [], "bgp dampening"), "enabled false")
    # without dampening a withdrawal leaves no history
    r3_announces(tgen, False)
    wait_for(r1_is(tgen, (None,)), "the withdrawal without dampening")
    r3_announces(tgen, True)
    wait_for(r2_has(tgen, True), "r3's route at r2")

    commit(r1, dampening({"enabled": True}))
    wait_for(
        lines_are(r1, V4, ["bgp dampening 6 1000 1500 20"], "bgp dampening"),
        "enabled true again",
    )
    remove(r1, "ipv4-unicast/dampening")
    wait_for(lines_are(r1, V4, [], "bgp dampening"), "dampening unset")

    commit(r1, dampening({"enabled": True}))
    wait_for(
        lines_are(r1, V4, ["bgp dampening"], "bgp dampening"),
        "the classic defaults with the thresholds unset",
    )


def test_suppress_below_reuse_refused(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    data = dampening(
        {
            "half-life": 5,
            "reuse-threshold": 800,
            "suppress-threshold": 700,
            "max-suppress-time": 20,
        }
    )
    before = state_text(r1)

    def unchanged():
        assert state_text(r1) == before, "bgpd's state changed"

    edit_refused(r1, "merge", BGP, {MODULE: data}, REFUSED, BGP, unchanged)
    r1.net.killRouterDaemons(["bgpd"])
    wait_for(backend(r1, present=False), "bgpd did not stop")
    edit_refused(r1, "merge", BGP, {MODULE: data}, REFUSED, BGP)
    r1.net.startRouterDaemons(["bgpd"])
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd did not come back")
    wait_for(lines_are(r1, V4, ["bgp dampening"], "bgp dampening"), "bgpd's dampening")


def test_the_same_tree_after_a_cold_start(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit(r1, dampening(PARAMS))
    wait_for(
        lines_are(r1, V4, ["bgp dampening 5 1000 1500 20"], "bgp dampening"),
        "dampening in bgpd",
    )

    def observe():
        return [l for l in family_lines(r1, V4) if l.startswith("bgp dampening")]

    same_tree(tgen, observe, "dampening", NAMES)
    # a new bgpd dampens with the tree's parameters
    wait_for(r1_is(tgen, ("valid",)), "r3's route at r1 after the restarts")
    flap(tgen)
    flap(tgen)
    wait_for(r1_is(tgen, ("damped",)), "the route suppressed after the restarts")
