#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Routes refused because an external neighbor has no inbound policy
(ebgp-requires-policy) are routes refused by the import policy: the limit
that counts rejected routes counts them, and filtered-routes lists them.

r2 (classic, AS 65002) sends r1 two IPv4 routes. r1 keeps r2's routes
before its policy (keep-pre-policy-routes) and has no inbound policy.

- ebgp-requires-policy off: both routes are accepted, filtered-routes
  of one of them lists nothing.
- ebgp-requires-policy on, with a new weight that replays the stored
  routes: both are refused, filtered-routes lists both, and each alone.
- A limit of 1: two refused routes, none accepted, the session stays.
- The same limit counting the rejected routes: two routes, the session
  ends with the Max-Prefix Cease.
"""

import json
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
    log_length,
    log_since,
    neighbor,
    put,
    session,
    start,
    stays_up,
    tree_of,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ROUTES = ["10.9.1.0/24", "10.9.2.0/24"]
MAX_PREFIX = "received from neighbor %s 6/1" % R1


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def tree(requires, weight=None, limit=None):
    """r1's tree: ebgp-requires-policy requires, r2 kept before the policy
    in IPv4 unicast, with weight and the prefix-limit container limit."""
    family = {"keep-pre-policy-routes": True}
    if weight is not None:
        family["weight"] = weight
    if limit is not None:
        family["prefix-limit"] = limit
    entry = {
        "address": R2,
        "remote-as": 65002,
        "address-family": {"ipv4-unicast": family},
    }
    data = tree_of([entry])
    data["ebgp-requires-policy"] = requires
    return data


def accepted(r1, count):
    "A check: r1 accepts count IPv4 unicast routes of r2."

    def check():
        family = neighbor(r1, R2).get("addressFamilyInfo", {}).get("ipv4Unicast", {})
        got = family.get("acceptedPrefixCounter")
        return None if got == count else "r1 accepts %s, not %s" % (got, count)

    return check


def filtered(r1, prefix=""):
    """The prefixes of r2 that r1 shows as refused (filtered-routes, of
    prefix where given). Fails on an answer without its counter."""
    out = r1.vtysh_cmd(
        "show bgp ipv4 unicast neighbors %s filtered-routes %s json" % (R2, prefix)
    )
    got = json.loads(out)
    assert "totalPrefixCounter" in got, "no filtered-routes answer: %s" % out
    return sorted(got.get("receivedRoutes", {}))


def filtered_are(r1, want, prefix=""):
    "A check: filtered() is want."

    def check():
        got = filtered(r1, prefix)
        return None if got == want else "filtered %s, not %s" % (got, want)

    return check


def received(r1, prefix):
    """The prefixes of r2 that r1 shows as received (received-routes of
    prefix). Fails on an answer without its counter."""
    out = r1.vtysh_cmd(
        "show bgp ipv4 unicast neighbors %s received-routes %s json" % (R2, prefix)
    )
    got = json.loads(out)
    assert "totalPrefixCounter" in got, "no received-routes answer: %s" % out
    return sorted(got.get("receivedRoutes", {}))


def test_the_routes_come(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    wait_for(backend(r1), "bgpd is no backend of mgmtd")
    networks = "".join("  network %s\n" % route for route in ROUTES)
    classic_peer(
        r2,
        65002,
        R1,
        " address-family ipv4 unicast\n%s exit-address-family\n" % networks,
    )
    put(r1, tree(False))
    wait_for(established(r2, R1), "r2 never reached r1")
    wait_for(accepted(r1, 2), "r2's routes at r1")
    wait_for(filtered_are(r1, []), "r1 refuses r2's routes without the rule")
    assert received(r1, ROUTES[0]) == ROUTES[:1], received(r1, ROUTES[0])
    assert filtered(r1, ROUTES[0]) == [], filtered(r1, ROUTES[0])


def test_the_required_policy_refuses(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    put(r1, tree(True, weight=5))
    wait_for(accepted(r1, 0), "r1 accepts r2's routes without a policy")
    wait_for(filtered_are(r1, ROUTES), "filtered-routes without the refused routes")
    for route in ROUTES:
        assert filtered(r1, route) == [route], filtered(r1, route)


def test_the_limit_without_the_rejected_stays(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)
    at = log_length(r2)
    put(r1, tree(True, weight=5, limit={"maximum": 1}))
    wait_for(stays_up(r2, R1, before), "the session changed")
    got = [line for line in log_since(r2, at) if MAX_PREFIX in line]
    assert got == [], got


def test_the_limit_with_the_rejected_ends_the_session(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    at = log_length(r2)
    put(
        r1,
        tree(True, weight=5, limit={"maximum": 1, "count-rejected-routes": True}),
    )

    def the_cease():
        got = [line for line in log_since(r2, at) if MAX_PREFIX in line]
        return None if len(got) == 1 else "r2 logged %s" % got

    wait_for(the_cease, "no single Max-Prefix Cease for two refused routes")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
