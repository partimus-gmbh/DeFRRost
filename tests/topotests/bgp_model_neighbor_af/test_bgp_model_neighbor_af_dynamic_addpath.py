#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A family enabled or disabled on a session of the dynamic capability resets
the session once (Cease, configuration change): its families and their
ADD-PATH are the ones a new OPEN exchange gives (families_plan()).

r2 (classic, AS 65002, passive) has the dynamic capability with r1 and
IPv4 and IPv6 unicast. r1 writes capability/dynamic true for r2 and
enables IPv6 unicast. Read at r2: the families both exchange, the ones
in which r2 sends paths with IDs (it announced send, r1 receive) and the
ones in which r1 does.

- IPv6 enabled, ADD-PATH in neither direction: one reset, both families.
- IPv6 disabled: one reset, IPv4 alone.
- r2 sends all paths in IPv6, in its OPEN of a new session; IPv6 enabled
  at r1: one reset, r2 sends IPv6 with IDs.
- The tree from a cold start (same_tree()); no reset beyond the plan.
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
    classic,
    classic_peer,
    established,
    loads_ok,
    neighbor,
    no_reset_beyond_the_plan,
    put,
    same_tree,
    session,
    start,
    tree_of,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def tree(ipv6=None):
    "r1's tree: r2 with the dynamic capability; ipv6: IPv6 unicast's admin-state."
    families = {}
    if ipv6 is not None:
        families["ipv6-unicast"] = {"admin-state": ipv6}
    entry = {
        "address": R2,
        "remote-as": 65002,
        "capability": {"dynamic": True},
        "address-family": families,
    }
    return tree_of([entry])


def r2_state(r2):
    """At r2: the families r1 and r2 exchange, and the ones of them in which
    r2 sends paths with IDs and in which r1 does (a family that went keeps
    its flags of the OPEN)."""
    caps = neighbor(r2, R1).get("neighborCapabilities", {})
    families = sorted(
        family
        for family, mp in caps.get("multiprotocolExtensions", {}).items()
        if mp.get("advertisedAndReceived")
    )
    addpath = caps.get("addPath", {})

    def both(family, ours, theirs):
        flags = addpath.get(family, {})
        return flags.get(ours) is True and flags.get(theirs) is True

    return {
        "families": families,
        "r2 sends": [f for f in families if both(f, "txAdvertised", "rxReceived")],
        "r1 sends": [f for f in families if both(f, "rxAdvertised", "txReceived")],
    }


def state_is(r2, want):
    "A check: r2_state() is want."

    def check():
        got = r2_state(r2)
        return None if got == want else "%s, not %s" % (got, want)

    return check


IPV4_ALONE = {"families": ["ipv4Unicast"], "r2 sends": [], "r1 sends": []}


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
        " exit-address-family\n" % (R1, R1, R1),
    )
    put(r1, tree())
    wait_for(established(r2, R1), "r2 never reached r1")
    wait_for(state_is(r2, IPV4_ALONE), "IPv4 alone")


def test_enable_without_addpath_resets(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)
    put(r1, tree("enable"))
    after_change(r2, R1, before, True)
    wait_for(
        state_is(
            r2,
            {
                "families": ["ipv4Unicast", "ipv6Unicast"],
                "r2 sends": [],
                "r1 sends": [],
            },
        ),
        "IPv6 without ADD-PATH",
    )


def test_disable_resets(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)
    put(r1, tree("disable"))
    after_change(r2, R1, before, True)
    wait_for(state_is(r2, IPV4_ALONE), "IPv6 disabled")


def test_enable_with_the_peers_send_resets(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    wait_for(state_is(r2, IPV4_ALONE), "IPv6 disabled")
    classic(
        r2,
        "router bgp 65002\n"
        " address-family ipv6 unicast\n"
        "  neighbor %s addpath-tx-all-paths\n"
        " exit-address-family\n" % R1,
    )
    # a session whose OPENs have r2's send in IPv6 and no IPv6 of r1
    before = session(r2, R1)
    r2.vtysh_cmd("clear bgp %s" % R1)

    def came_back():
        if session(r2, R1)["connections"] <= before["connections"]:
            return "r2: still the session of %s" % before
        return established(r2, R1)()

    wait_for(came_back, "r2's new session")
    wait_for(state_is(r2, IPV4_ALONE), "IPv4 alone in the new session")
    before = session(r2, R1)
    put(r1, tree("enable"))
    after_change(r2, R1, before, True)
    wait_for(
        state_is(
            r2,
            {
                "families": ["ipv4Unicast", "ipv6Unicast"],
                "r2 sends": ["ipv6Unicast"],
                "r1 sends": [],
            },
        ),
        "IPv6 with r2's send",
    )


def test_cold_start(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    same_tree(tgen, lambda: r2_state(r2), "ADD-PATH of IPv6 at r2", (("r2", R1),))


def test_no_reset_beyond_the_plan(tgen):
    "Every reset a setter of the commits recorded was planned (bgp_session_hold.c)."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    no_reset_beyond_the_plan(tgen.gears["r1"])
