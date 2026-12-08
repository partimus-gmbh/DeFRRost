#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The prefix limit of a neighbor in a family toward r2 (classic, AS 65002), which
sends r1 100 IPv4 routes: 95 (10.1.N.0/24) with r1's AS 65001 in their AS_PATH
("65002 65001"), 5 (10.2.N.0/24) without. r1 keeps r2's routes before its
policy and accepts its own AS once (allow-own-as 1): 100 routes.

- One commit removes allow-own-as and sets a limit of 10: r1 replays the
  stored routes and checks the limit at the end of the replay: 5 routes,
  no Max-Prefix Cease, the session stays.
- One commit sets a limit of 3 and disables r2: r2 gets the Cease of the
  administrative shutdown only (6/2), no Max-Prefix Cease (6/1).
- A limit of 3 with restart-interval 1: one Max-Prefix Cease at r2, and r1
  connects again after the interval.
- The leaves of prefix-limit through their states at the group G and
  its member r2 (the unit: the layer that writes maximum gives the
  options): what bgpd runs with.
- The tree from a cold start (same_tree()).
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from neighbor_af_lib import (
    R1,
    R2,
    backend,
    bgp_set,
    classic_peer,
    established,
    family_lines,
    lines_are,
    loads_ok,
    log_length,
    log_since,
    neighbor,
    no_reset_beyond_the_plan,
    policy,
    put,
    same_tree,
    session,
    start,
    stays_up,
    tree_of,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

V4 = "address-family ipv4 unicast"
LIMIT = "neighbor %s maximum-prefix " % R2
NOTE = "received from neighbor %s 6/" % R1
ADMIN = NOTE + "2"
MAX_PREFIX = NOTE + "1"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def tree(family, disabled=False, group=None):
    """r1's tree: r2 with the leaves family in IPv4 unicast, kept before the
    policy; disabled: r2's admin-state disable; group: r2 a member of G with
    the leaves group in IPv4 unicast."""
    entry = {
        "address": R2,
        "address-family": {
            "ipv4-unicast": dict(family, **{"keep-pre-policy-routes": True})
        },
    }
    groups = None
    if group is None:
        entry["remote-as"] = 65002
    else:
        entry["group"] = "G"
        groups = [
            {
                "name": "G",
                "remote-as": 65002,
                "address-family": {"ipv4-unicast": group},
            }
        ]
    if disabled:
        entry["admin-state"] = "disable"
    return tree_of([entry], groups)


def accepted(r1, count):
    "A check: r1 accepts count IPv4 unicast routes of r2."

    def check():
        family = neighbor(r1, R2).get("addressFamilyInfo", {}).get("ipv4Unicast", {})
        got = family.get("acceptedPrefixCounter")
        return (
            None
            if got == count
            else "r1 accepts %s routes of r2, not %s" % (got, count)
        )

    return check


def notes_since(r2, at):
    "The NOTIFICATIONs r2 logged from r1 since the log length at."
    return [line for line in log_since(r2, at) if NOTE in line]


def test_the_routes_come(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    wait_for(backend(r1), "bgpd is no backend of mgmtd")
    own = {
        "sequence": 5,
        "action": "permit",
        "ipv4-prefix": "10.1.0.0/16",
        "ipv4-prefix-length-lesser-or-equal": 24,
    }
    prepend = {
        "sequence": 10,
        "action": "permit",
        "match-condition": [
            {
                "condition": "frr-route-map:ipv4-prefix-list",
                "rmap-match-condition": {"list-name": "OWN"},
            }
        ],
        "set-action": [bgp_set("as-path-prepend", "prepend-as-path", "65001")],
    }
    policy(
        r2,
        [{"name": "TO-R1", "entry": [prepend, {"sequence": 20, "action": "permit"}]}],
        [{"type": "ipv4", "name": "OWN", "entry": [own]}],
    )
    networks = "".join("  network 10.1.%d.0/24\n" % n for n in range(95))
    networks += "".join("  network 10.2.%d.0/24\n" % n for n in range(5))
    classic_peer(
        r2,
        65002,
        R1,
        " address-family ipv4 unicast\n"
        "%s"
        "  neighbor %s route-map TO-R1 out\n"
        " exit-address-family\n" % (networks, R1),
    )
    put(r1, tree({"allow-own-as": 1}))
    wait_for(established(r2, R1), "r2 never reached r1")
    wait_for(accepted(r1, 100), "r1 with its own AS accepted once", count=90)


def test_the_limit_after_the_replay(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)
    at = log_length(r2)
    put(r1, tree({"prefix-limit": {"maximum": 10}}))
    wait_for(accepted(r1, 5), "the replay without allow-own-as")
    wait_for(lines_are(r1, V4, [LIMIT + "10"], LIMIT), "the limit in bgpd")
    wait_for(stays_up(r2, R1, before), "the session changed")
    assert notes_since(r2, at) == [], notes_since(r2, at)


def test_the_limit_and_the_shutdown(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    at = log_length(r2)
    put(r1, tree({"prefix-limit": {"maximum": 3}}, disabled=True))

    def the_admin_cease():
        got = notes_since(r2, at)
        if len(got) == 1 and ADMIN in got[0]:
            return None
        return "r2 logged %s" % got

    wait_for(the_admin_cease, "not the administrative Cease alone")
    put(r1, tree({"prefix-limit": {"maximum": 10}}))
    wait_for(established(r2, R1), "r2 did not come back")
    wait_for(accepted(r1, 5), "the routes after the shutdown")
    # when the session comes back both ends connect: the loser of that
    # collision is told so with a Cease of its own, which is not r1's
    # decision about the limit or the shutdown
    got = [
        note
        for note in notes_since(r2, at)
        if "Connection Collision Resolution" not in note
    ]
    assert len(got) == 1 and ADMIN in got[0] and MAX_PREFIX not in got[0], got


def test_the_prefix_limit_steps(tgen):
    "The leaves of the unit at G and r2; limits above the 5 routes, no trip."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    both = {"maximum": 60, "warning-threshold": 80, "restart-interval": 5}
    walk = [
        # (r2's prefix-limit, G's prefix-limit, the line bgpd prints)
        ({}, {"maximum": 50, "warning-only": True}, "50 warning-only"),
        ({"maximum": 60}, {"maximum": 50, "warning-only": True}, "60"),
        ({"maximum": 60, "warning-only": False}, {"maximum": 50}, "60"),
        ({"maximum": 60, "warning-only": True}, {"maximum": 50}, "60 warning-only"),
        (dict(both, **{"count-rejected-routes": True}), {}, "60 80 restart 5 force"),
        (dict(both, **{"count-rejected-routes": False}), {}, "60 80 restart 5"),
        (both, {"maximum": 50, "count-rejected-routes": True}, "60 80 restart 5"),
        ({}, {"maximum": 50, "count-rejected-routes": True}, "50 force"),
        ({}, {}, None),
    ]
    before = session(r2, R1)
    for own, group, line in walk:
        family = {"prefix-limit": own} if own else {}
        group_family = {"prefix-limit": group} if group else {}
        if group_family:
            group_family["keep-pre-policy-routes"] = True
        put(r1, tree(family, group=group_family))
        wait_for(
            lines_are(r1, V4, [LIMIT + line] if line else [], LIMIT),
            "r2 %s under G %s" % (own, group),
        )
    wait_for(stays_up(r2, R1, before), "a prefix-limit step touched the session")
    wait_for(accepted(r1, 5), "the routes after the steps")


def test_cold_start(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    put(r1, tree({"prefix-limit": {"maximum": 20, "warning-threshold": 90}}))
    wait_for(lines_are(r1, V4, [LIMIT + "20 90"], LIMIT), "the limit in bgpd")

    def observe():
        family = neighbor(r1, R2).get("addressFamilyInfo", {}).get("ipv4Unicast", {})
        return {
            "accepted": family.get("acceptedPrefixCounter"),
            "lines": [line for line in family_lines(r1, V4) if line.startswith(LIMIT)],
        }

    same_tree(tgen, observe, "the prefix limit", (("r2", R1),))


def test_the_limit_trips_and_restarts(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    wait_for(established(r2, R1), "r2 not up before the trip")
    at = log_length(r2)
    connections = session(r2, R1)["connections"]
    put_at = time.monotonic()
    put(r1, tree({"prefix-limit": {"maximum": 3, "restart-interval": 1}}))

    def one_max_prefix_cease():
        got = notes_since(r2, at)
        if got and MAX_PREFIX in got[0]:
            return None
        return "r2 logged %s" % got

    wait_for(one_max_prefix_cease, "no Max-Prefix Cease first")

    # r1 holds the session down on its restart timer of one minute, started
    # at the trip, which came after put_at. The read took place between
    # read_at and read_done: the bounds hold however late a read or a poll
    # is (a second each for the timer's rounding to seconds).
    read_at = time.monotonic()
    peer = (r1.vtysh_json("show bgp neighbors %s json" % R2) or {}).get(R2, {})
    read_done = time.monotonic()
    remaining = peer.get("restartInTimerMsec")
    assert peer.get("prefixesConfigExceedMax") and remaining is not None, peer
    since_put = (read_done - put_at) * 1000
    assert (
        60000 - since_put - 1000 <= remaining <= 60000
    ), "r1 restarts in %s ms, %d ms after the commit" % (remaining, since_put)
    seen = []

    def again():
        got = session(r2, R1)["connections"]
        if got == connections + 1:
            seen.append(time.monotonic())
            return None
        return "r2 had %s sessions with r1, not %d" % (got, connections + 1)

    # one restart: the next trip holds the session down a minute more
    wait_for(again, "r1 did not connect again after the restart interval", count=150)
    early = read_at + remaining / 1000.0 - 1 - seen[0]
    assert early <= 0, "r1 connected again %.1f s before its restart timer" % early


def test_no_reset_beyond_the_plan(tgen):
    "Every reset a setter of the commits recorded was planned (bgp_session_hold.c)."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    no_reset_beyond_the_plan(tgen.gears["r1"])
