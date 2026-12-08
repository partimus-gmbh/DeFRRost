#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The overflow of a prefix limit ends with the family whose limit tripped.

r2 (classic, AS 65002, passive) sends r1 five IPv4 routes and has IPv6
unicast with r1 too. r1 limits IPv4 unicast of r2 to 3 routes (no
restart).

- The session trips IPv4's limit: r1 is over the limit and stays down.
- One commit disables IPv4 unicast of r2 and keeps its prefix-limit: the
  session comes up with IPv6 alone, r1 is no longer over the limit.
  If the overflow stayed, the session would stay down, where a cold
  start with the same tree comes up.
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
    backend,
    classic_peer,
    established,
    loads_ok,
    log_since,
    neighbor,
    put,
    same_tree,
    start,
    tree_of,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

LIMIT = {"prefix-limit": {"maximum": 3}}


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def tree(ipv4_state):
    "r1's tree: r2 with IPv6 unicast and IPv4 unicast (ipv4_state) limited to 3."
    entry = {
        "address": R2,
        "remote-as": 65002,
        "address-family": {
            "ipv4-unicast": dict(LIMIT, **{"admin-state": ipv4_state}),
            "ipv6-unicast": {"admin-state": "enable"},
        },
    }
    return tree_of([entry])


def over_limit(r1):
    "Whether r1 shows r2 over the limit."
    return neighbor(r1, R2).get("prefixesConfigExceedMax") is True


def r2_families(r2):
    "The families r2 exchanges with r1 (both advertised them)."
    caps = neighbor(r2, R1).get("neighborCapabilities", {})
    return sorted(
        family
        for family, state in caps.get("multiprotocolExtensions", {}).items()
        if state.get("advertisedAndReceived")
    )


def test_the_limit_trips(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    wait_for(backend(r1), "bgpd is no backend of mgmtd")
    networks = "".join("  network 10.97.%d.0/24\n" % n for n in range(1, 6))
    classic_peer(
        r2,
        65002,
        R1,
        " neighbor %s passive\n"
        " address-family ipv4 unicast\n"
        "%s"
        " exit-address-family\n"
        " address-family ipv6 unicast\n"
        "  neighbor %s activate\n"
        " exit-address-family\n" % (R1, networks, R1),
    )
    put(r1, tree("enable"))

    def check():
        return None if over_limit(r1) else "r1 not over the limit"

    wait_for(check, "the overflow of IPv4")


def test_disable_ends_overflow(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    put(r1, tree("disable"))
    wait_for(established(r2, R1), "the session after IPv4 went")

    def check():
        got = r2_families(r2)
        if got != ["ipv6Unicast"]:
            return "r2 exchanges %s" % got
        return "r1 is over the limit" if over_limit(r1) else None

    wait_for(check, "IPv6 alone, no overflow")


def test_cold_start(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    def observe():
        return {"families": r2_families(r2), "over": over_limit(r1)}

    same_tree(tgen, observe, "IPv4 disabled with its limit", (("r2", R1),))


def test_no_reset_beyond_the_plan(tgen):
    "Every reset a setter of the commits recorded was planned (bgp_session_hold.c)."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    beyond = [
        line for line in log_since(tgen.gears["r1"], 0) if "beyond the plan's" in line
    ]
    assert beyond == [], beyond
