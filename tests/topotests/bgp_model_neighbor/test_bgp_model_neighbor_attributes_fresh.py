#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A change of discard-attributes or treat-as-withdraw-attributes asks the
peer for its routes anew: the stored routes were parsed under the old
lists and lost what they discarded. r2 (AS 65002) sends
198.51.100.0/24 with a COMMUNITIES attribute (8) to r1 (model) and to r3
(classic, AS 65003, soft-reconfiguration inbound toward r2). r2 logs its
neighbor events (the ROUTE-REFRESHes it receives).

- Model, r1 keeps r2's routes (keep-pre-policy-routes): 8 moves from
  discard to treat-as-withdraw in one commit; r1 loses the route, r2
  receives one ROUTE-REFRESH of IPv4 unicast and the session stays.
  A stored route without 8 that is replayed would stay.
- Model, r1 keeps nothing: 8 moves back to discard in one commit; one
  ROUTE-REFRESH, the route is back without 8.
- Model, r2 without capabilities (dont-capability-negotiate, no route
  refresh): 8 moves to treat-as-withdraw; one Cease at r2, then r1 has no
  route.
- Classic, r3: discard 8, then in two commands 8 moves to treat-as-withdraw;
  r3 loses the route.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import edit_ok
from neighbor_lib import (
    BGP,
    INSTANCE,
    MODULE,
    R1,
    R2,
    R3,
    backend,
    bgp_set,
    classic,
    commit,
    established,
    loads_ok,
    log_length,
    log_since,
    merged,
    peer,
    policy,
    session,
    start,
    stays_up,
    wait_for,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="its subject is a classic bgpd: r3 as a classic peer (test_classic_a_move_asks_the_peer)"
    ),
]

PREFIX = "198.51.100.0/24"
DISCARD = "discard-attributes"
WITHDRAW = "treat-as-withdraw-attributes"
REQUEST = "rcvd route-refresh (REQUEST) for IPv4/unicast"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, ("r1", "r2", "r3"), classic=("r3",))
    yield tgen
    tgen.stop_topology()


def tree(lists, keep):
    """r1's whole tree: r2 with the lists (dict of list name to codes),
    keeping its routes of IPv4 unicast where keep."""
    data = dict(INSTANCE)
    data["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    entry = {
        "address": R2,
        "remote-as": 65002,
        "address-family": {"ipv4-unicast": {"keep-pre-policy-routes": keep}},
    }
    entry.update(lists)
    data["neighbor"] = [entry]
    return data


def put(r1, lists, keep):
    "Replace r1's tree by tree(lists, keep) in one commit."
    edit_ok(r1, "replace", BGP, {MODULE: tree(lists, keep)})


def carries(router, community):
    """A check: router has PREFIX from r2 with (True) or without (False)
    the community; None: no route from r2."""

    def check():
        reply = json.loads(router.vtysh_cmd("show bgp ipv4 unicast %s json" % PREFIX))
        path = None
        for one in reply.get("paths", []):
            if one.get("peer", {}).get("peerId") == R2:
                path = one
        if community is None:
            return None if path is None else "%s still has %s" % (router.name, PREFIX)
        if path is None:
            return "%s has no %s from r2" % (router.name, PREFIX)
        if ("community" in path) == community:
            return None
        return "%s: %s with community %s" % (router.name, PREFIX, "community" in path)

    return check


def requests_from_r1(r2, at):
    "The ROUTE-REFRESH requests of IPv4 unicast r2 logged from r1 since at."
    return len(
        [line for line in log_since(r2, at) if line.endswith(REQUEST) and R1 in line]
    )


def again(r2, before):
    """A check: r2's session to r1 is Established again, a later one than
    before (session()): r2 changed its own side and reset it."""

    def check():
        if session(r2, R1)["connections"] <= before["connections"]:
            return "r2: still the session of %s" % before
        return established(r2, R1)()

    return check


def capabilities(r2, send):
    """r2 sends its capabilities to r1 (send) or none
    (dont-capability-negotiate) from its next session on, and starts it:
    the flag acts on no session (peer_change_none), so r2 clears its own
    (clear bgp, a Cease from r2). Waits for the new session."""
    before = session(r2, R1)
    commit(r2, {"neighbor": [{"address": R1, "capability": {"negotiation": send}}]})
    r2.vtysh_cmd("clear bgp %s" % R1)
    wait_for(
        again(r2, before),
        "r2 did not come back %s capabilities" % ("with" if send else "without"),
    )


def reset_once(r2, before):
    """A check: r2 received one NOTIFICATION more from r1 than before
    (session()) and its session is Established again."""

    def check():
        notes = session(r2, R1)["notes"]
        if notes != before["notes"] + 1:
            return "r2 received %d NOTIFICATIONs, not one" % (notes - before["notes"])
        return established(r2, R1)()

    return check


def moved(r1, r2, lists, keep, community, what):
    """Commit lists and keep: r1's route is as community says, r2 received
    one ROUTE-REFRESH of IPv4 unicast from r1 and its session stays."""
    before = session(r2, R1)
    at = log_length(r2)
    put(r1, lists, keep)
    wait_for(carries(r1, community), what)

    def one():
        got = requests_from_r1(r2, at)
        return None if got == 1 else "%s: r2 received %d ROUTE-REFRESHes" % (what, got)

    wait_for(one, "%s: not one ROUTE-REFRESH" % what)
    wait_for(stays_up(r2, R1, before, by_ms=1000), "%s touched the session" % what)
    assert one() is None, one()


def test_the_routes_come(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    wait_for(backend(r1), "bgpd is no backend of mgmtd")
    mark = [bgp_set("set-community", "community-string", "65002:1")]
    policy(
        r2,
        [
            {
                "name": "MARK",
                "entry": [{"sequence": 10, "action": "permit", "set-action": mark}],
            }
        ],
    )
    marked = {"address-family": {"ipv4-unicast": {"export-route-map": "MARK"}}}
    peer(
        r2,
        65002,
        neighbor=marked,
        tree={
            "network-requires-rib-route": False,
            "neighbor": [
                merged(
                    {
                        "address": R3,
                        "remote-as": 65003,
                        "timers": {"connect-retry": 1},
                    },
                    marked,
                )
            ],
            "address-family": {"ipv4-unicast": {"network": [{"prefix": PREFIX}]}},
        },
    )
    classic(
        r3,
        "router bgp 65003\n"
        " no bgp ebgp-requires-policy\n"
        " neighbor %s remote-as 65002\n"
        " neighbor %s timers connect 1\n"
        " address-family ipv4 unicast\n"
        "  neighbor %s soft-reconfiguration inbound\n"
        " exit-address-family\n" % (R2, R2, R2),
    )
    put(r1, {DISCARD: [8]}, True)
    wait_for(established(r2, R1), "r2 never reached r1")
    wait_for(established(r2, R3), "r2 never reached r3")
    wait_for(carries(r1, False), "r1 does not have r2's route without 8")
    wait_for(carries(r3, True), "r3 does not have r2's route with 8")


def test_a_move_asks_the_peer_not_the_storage(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    moved(r1, r2, {WITHDRAW: [8]}, True, None, "8 moved to treat-as-withdraw")


def test_a_move_is_one_request(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    moved(r1, r2, {DISCARD: [8]}, False, False, "8 moved back to discard")


def test_a_peer_without_refresh_is_reset_once(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    capabilities(r2, False)
    wait_for(carries(r1, False), "r1 does not have r2's route without 8")
    before = session(r2, R1)
    put(r1, {WITHDRAW: [8]}, False)
    wait_for(reset_once(r2, before), "not one Cease at r2")
    before = session(r2, R1)
    wait_for(stays_up(r2, R1, before, by_ms=1000), "a second reset")
    wait_for(carries(r1, None), "r1 kept the route after the reset")
    capabilities(r2, True)


def test_classic_a_move_asks_the_peer(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r3 = tgen.gears["r3"]
    classic(r3, "router bgp 65003\n neighbor %s path-attribute discard 8\n" % R2)
    wait_for(carries(r3, False), "r3 kept 8")
    classic(
        r3,
        "router bgp 65003\n"
        " no neighbor %s path-attribute discard 8\n"
        " neighbor %s path-attribute treat-as-withdraw 8\n" % (R2, R2),
    )
    wait_for(carries(r3, None), "r3 kept the route stored without 8")
