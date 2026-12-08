#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The families a commit changes on a session of the dynamic capability.

r2 (classic, AS 65002) has the dynamic capability with r1 and is in IPv4
unicast, IPv6 unicast, IPv4 unreachability, IPv6 flowspec and link-state
with it. r1 writes capability/dynamic true for r2. The families of a
session are negotiated by its OPEN alone: a commit that enables or
disables a family resets the session once (Cease, configuration change),
also where it changes two families, and the new session has what a fresh
OPEN gives.

- admin-state of ipv4-unreachability through its states at the peer-group
  G and its member r2: r2 sees r1 in the family or not; bgpd runs with the
  activation; a step that changes the activation resets once, one that
  keeps it resets nothing.
- allow-own-as, advertised-prefix-limit and the prefix limit of
  ipv4-unreachability set with its activation (one reset) and removed
  (none): what bgpd runs with.
- link-state and ipv6-flowspec enabled and disabled together (the
  registration with zebra's link-state database and the table manager
  behind them): r2 sees r1 in the family or not, one reset per commit.
- IPv6 unicast enabled with receive-paths-limit 7 in one commit: one
  reset, r2 holds IPv6 unicast and r1's limit 7 for it from the OPEN.
- The tree from a cold start (same_tree()).
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from neighbor_af_lib import (
    R1,
    R2,
    after_change,
    backend,
    classic_peer,
    entry_of,
    established,
    lines_are,
    loads_ok,
    neighbor,
    no_reset_beyond_the_plan,
    put,
    same_tree,
    session,
    set_leaf,
    start,
    steps,
    tree_of,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

UNREACH = "address-family ipv4 unreachability"
LINK_STATE = "address-family link-state link-state"
FLOWSPEC = "address-family ipv6 flowspec"
NEIGHBOR = "neighbor %s " % R2
ACTIVATE = "neighbor %s activate" % R2


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def tree(families=None, group=None):
    """r1's tree: r2 with the dynamic capability and families; group: r2 a
    member of G with the families group."""
    entry = {
        "address": R2,
        "capability": {"dynamic": True},
        "address-family": dict(families or {}),
    }
    groups = None
    if group is None:
        entry["remote-as"] = 65002
    else:
        entry["peer-group"] = "G"
        groups = [{"name": "G", "remote-as": 65002, "address-family": group}]
    return tree_of([entry], groups)


def r2_families(r2):
    "The families r2 exchanges with r1 (both advertised them)."
    caps = neighbor(r2, R1).get("neighborCapabilities", {})
    return sorted(
        family
        for family, state in caps.get("multiprotocolExtensions", {}).items()
        if state.get("advertisedAndReceived")
    )


def in_family(r2, family, want):
    "A check: r2 exchanges family with r1 (want True) or not."

    def check():
        got = family in r2_families(r2)
        return None if got == want else "%s at r2: %s, not %s" % (family, got, want)

    return check


def test_the_session_comes(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    wait_for(backend(r1), "bgpd is no backend of mgmtd")
    classic_peer(
        r2,
        65002,
        R1,
        " neighbor %s passive\n"
        " neighbor %s capability dynamic\n"
        " address-family ipv6 unicast\n"
        "  neighbor %s activate\n"
        " exit-address-family\n"
        " address-family ipv4 unreachability\n"
        "  neighbor %s activate\n"
        " exit-address-family\n"
        " address-family ipv6 flowspec\n"
        "  neighbor %s activate\n"
        " exit-address-family\n"
        " address-family link-state link-state\n"
        "  neighbor %s activate\n"
        " exit-address-family\n" % (R1, R1, R1, R1, R1, R1),
    )
    put(r1, tree())
    wait_for(established(r2, R1), "r2 never reached r1")
    wait_for(in_family(r2, "ipv4Unicast", True), "IPv4 unicast")


def test_unreachability_steps(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    current = tree({"ipv4-unreachability": {}}, {"ipv4-unreachability": {}})
    put(r1, current)
    # unset at both layers: not active, as before
    was_on = False
    for layer, value, resolved in steps("enable", "disable"):
        entry = entry_of(current, layer)["address-family"]["ipv4-unreachability"]
        set_leaf(entry, "admin-state", value)
        on = resolved == "enable"
        before = session(r2, R1)
        put(r1, current)
        wait_for(
            lines_are(r1, UNREACH, [ACTIVATE] if on else [], ACTIVATE),
            "the activation of %s at %s" % (value, layer),
        )
        after_change(r2, R1, before, on != was_on)
        wait_for(
            in_family(r2, "ipv4Unreachability", on),
            "unreachability %s at %s" % (value, layer),
        )
        was_on = on


def test_unreachability_settings(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    settings = {
        "admin-state": "enable",
        # 3 is printed without its number (BGP_ALLOWAS_IN_DEFAULT)
        "allow-own-as": 5,
        "advertised-prefix-limit": 20,
        "prefix-limit": {"maximum": 50, "warning-only": True},
    }
    # the first commit activates the family, the second keeps it
    for family, lines, reset in (
        (
            settings,
            [
                NEIGHBOR + "activate",
                NEIGHBOR + "maximum-prefix 50 warning-only",
                NEIGHBOR + "maximum-prefix-out 20",
                NEIGHBOR + "allowas-in 5",
            ],
            True,
        ),
        ({"admin-state": "enable"}, [NEIGHBOR + "activate"], False),
    ):
        before = session(r2, R1)
        put(r1, tree({"ipv4-unreachability": family}))
        wait_for(lines_are(r1, UNREACH, lines, NEIGHBOR), "unreachability %s" % family)
        after_change(r2, R1, before, reset)
    wait_for(in_family(r2, "ipv4Unreachability", True), "unreachability at r2")


def test_link_state_and_flowspec(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for state in ("enable", "disable"):
        on = state == "enable"
        before = session(r2, R1)
        put(
            r1,
            tree(
                {
                    "link-state": {"admin-state": state},
                    "ipv6-flowspec": {"admin-state": state},
                }
            ),
        )
        wait_for(
            lines_are(r1, LINK_STATE, [ACTIVATE] if on else [], ACTIVATE),
            "link-state %s in bgpd" % state,
        )
        wait_for(
            lines_are(r1, FLOWSPEC, [ACTIVATE] if on else [], ACTIVATE),
            "ipv6-flowspec %s in bgpd" % state,
        )
        # two families in one commit: one reset
        after_change(r2, R1, before, True)
        wait_for(in_family(r2, "linkState", on), "link-state %s at r2" % state)
        wait_for(in_family(r2, "ipv6Flowspec", on), "ipv6-flowspec %s at r2" % state)


def limit_held(r2, want):
    "A check: r2 holds want as r1's paths limit of IPv6 unicast (None: none)."

    def check():
        caps = neighbor(r2, R1).get("neighborCapabilities", {})
        got = (
            caps.get("pathsLimit", {}).get("ipv6Unicast", {}).get("receivedPathsLimit")
        )
        return None if got == want else "r2 holds %s, not %s" % (got, want)

    return check


def test_ipv6_with_its_paths_limit(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    put(r1, tree())
    wait_for(in_family(r2, "ipv4Unreachability", False), "unreachability before")
    wait_for(in_family(r2, "ipv6Unicast", False), "IPv6 unicast before")
    wait_for(established(r2, R1), "the session before")
    before = session(r2, R1)
    put(
        r1,
        tree(
            {
                "ipv6-unicast": {
                    "admin-state": "enable",
                    "addpath": {"receive-paths-limit": 7},
                }
            }
        ),
    )
    after_change(r2, R1, before, True)
    wait_for(in_family(r2, "ipv6Unicast", True), "IPv6 unicast at r2")
    wait_for(limit_held(r2, 7), "IPv6's paths limit at r2")


def test_cold_start(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    put(
        r1,
        tree(
            {
                "ipv6-unicast": {
                    "admin-state": "enable",
                    "addpath": {"receive-paths-limit": 7},
                },
                "ipv4-unreachability": {"admin-state": "enable"},
            }
        ),
    )
    wait_for(in_family(r2, "ipv4Unreachability", True), "unreachability at r2")

    def observe():
        return {"families": r2_families(r2), "limit": limit_held(r2, 7)()}

    same_tree(tgen, observe, "the families at r2", (("r2", R1),))


def test_no_reset_beyond_the_plan(tgen):
    "Every reset a setter of the commits recorded was planned (bgp_session_hold.c)."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    no_reset_beyond_the_plan(tgen.gears["r1"])
