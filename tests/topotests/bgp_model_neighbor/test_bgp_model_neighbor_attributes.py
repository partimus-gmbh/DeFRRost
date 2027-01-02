#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
discard-attributes and treat-as-withdraw-attributes of a model neighbor, seen
in the route r1 takes from r2: r2 sends 198.51.100.0/24 with a
COMMUNITIES attribute (8) and a LARGE_COMMUNITIES attribute (32).

- A list of the group G applies to its member r2; r2's own list
  replaces G's whole; when r2's last item goes, G's list is back.
- treat-as-withdraw takes the route away, its removal brings it back.
- A code moves from one list to the other in one commit, both ways.
- None of these changes touches the session (r2's uptime grows).
- Refused, with bgpd running and with bgpd stopped: a code in both
  resolved lists (at G alone, and across G and r2), a code BGP needs.
  Running, candidate, the session and the route stay as they were; bgpd
  started again takes mgmtd's running.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from layers_lib import MEMBER, write
from lib.policy_statements import communities, entry, large_communities, statement
from lib.mgmt_edit import config_loads_ok, edit_ok, edit_refused
from neighbor_lib import (
    BGP,
    INSTANCE,
    MODULE,
    R1,
    R2,
    backend,
    commit,
    established,
    loads_ok,
    peer,
    policies,
    remove,
    session,
    start,
    stays_up,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PREFIX = "198.51.100.0/24"
DISCARD = "discard-attributes"
WITHDRAW = "treat-as-withdraw-attributes"

# bgp_model_attribute_both_refused() and _refused(), bgpd/bgp_model_rules.c
BOTH = (
    "neighbor %s: 8 is in discard-attributes and in treat-as-withdraw-attributes: "
    "a received attribute is discarded or makes the route withdrawn, not both" % R2
)
FIXED = (
    "neighbor %s: discard-attributes: 2 (AS_PATH) cannot be listed: "
    "BGP needs the attribute" % R2
)

# Each refused merge below BGP (the BGP of vrf default) with its text.
REFUSED = [
    ({"group": [{"name": "G", WITHDRAW: [8]}]}, BOTH),
    ({"neighbor": [{"address": R2, WITHDRAW: [8]}]}, BOTH),
    ({"neighbor": [{"address": R2, DISCARD: [2]}]}, FIXED),
]
IDS = ["both-at-the-group", "both-across-group-and-member", "a-code-bgp-needs"]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, ("r1", "r2"))
    yield tgen
    tgen.stop_topology()


def tree(group=None, member=None):
    """r1's whole tree: G with the lists of group, r2 in G with the lists
    of member (dicts of list name to codes)."""
    data = dict(INSTANCE)
    data["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    data["group"] = [dict({"name": "G", "remote-as": 65002}, **(group or {}))]
    data["neighbor"] = [dict({"address": R2, "group": "G"}, **(member or {}))]
    return data


def route(r1):
    "The path of PREFIX r1 took from r2, None without one."
    reply = json.loads(r1.vtysh_cmd("show bgp ipv4 unicast %s json" % PREFIX))
    for path in reply.get("paths", []):
        if path.get("peer", {}).get("peerId") == R2:
            return path
    return None


def carries(r1, community, large):
    """A check: r1 has the route from r2, with (True) or without (False)
    the community and the large community; community None: no route."""

    def check():
        path = route(r1)
        if community is None:
            return None if path is None else "r1 still has %s: %s" % (PREFIX, path)
        if path is None:
            return "r1 has no %s from r2" % PREFIX
        got = ("community" in path, "largeCommunity" in path)
        if got == (community, large):
            return None
        return "r1's %s: community %s, large community %s" % (PREFIX, got[0], got[1])

    return check


def change(r1, r2, edit, community, large, what):
    "Run edit, then r1's route is as said and r2's session is the same one."
    before = session(r2, R1)
    edit()
    wait_for(carries(r1, community, large), what)
    wait_for(stays_up(r2, R1, before, by_ms=1000), "%s touched the session" % what)


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_the_route_comes_with_both_attributes(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    policies(
        r2,
        [
            statement(
                "MARK",
                entry(
                    10,
                    {},
                    {
                        "community": {"set": communities("65002:1")},
                        "large-community": {"set": large_communities("65002:1:1")},
                    },
                ),
                default="reject",
            )
        ],
    )
    peer(
        r2,
        65002,
        neighbor={"address-family": {"ipv4-unicast": {"export-policy": ["MARK"]}}},
        tree={
            "network-requires-rib-route": False,
            "address-family": {"ipv4-unicast": {"network": [{"prefix": PREFIX}]}},
        },
    )
    commit(r1, tree())
    wait_for(established(r2, R1), "r2 never reached r1")
    wait_for(carries(r1, True, True), "r1 does not have r2's route whole")


def test_the_groups_list_applies_to_its_member(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    change(
        r1, r2, lambda: write(r1, "group", DISCARD, [8]), False, True, "G's discard 8"
    )


def test_the_members_list_replaces_the_groups(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    change(r1, r2, lambda: write(r1, "neighbor", DISCARD, [32]), True, False, "r2's 32")


def test_the_groups_list_is_back_when_the_members_last_item_goes(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    change(
        r1,
        r2,
        lambda: remove(r1, "%s/%s[.='32']" % (MEMBER, DISCARD)),
        False,
        True,
        "r2's last item removed",
    )


def test_treat_as_withdraw_takes_the_route_and_gives_it_back(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    change(
        r1,
        r2,
        lambda: write(r1, "neighbor", WITHDRAW, [32]),
        None,
        None,
        "r2's withdraw 32",
    )
    change(
        r1,
        r2,
        lambda: remove(r1, "%s/%s[.='32']" % (MEMBER, WITHDRAW)),
        False,
        True,
        "r2's withdraw 32 removed",
    )


@pytest.mark.parametrize("data,message", REFUSED, ids=IDS)
def test_refused_with_bgpd(tgen, data, message):
    "G discards 8 here: each edit is refused, the route stays without it."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)

    def unchanged():
        wait_for(stays_up(r2, R1, before, by_ms=1000), "the refusal touched r2")
        wait_for(carries(r1, False, True), "the refusal changed r1's route")

    edit_refused(r1, "merge", BGP, {MODULE: data}, message, BGP, unchanged)


def test_a_code_moves_between_the_lists_in_one_commit(tgen):
    """G's list removed, r2's discard 8, then in one commit r2's 8 moves to
    treat-as-withdraw, and back."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    change(
        r1,
        r2,
        lambda: edit_ok(r1, "replace", BGP, {MODULE: tree(member={DISCARD: [8]})}),
        False,
        True,
        "r2's discard 8 in place of G's",
    )
    change(
        r1,
        r2,
        lambda: edit_ok(r1, "replace", BGP, {MODULE: tree(member={WITHDRAW: [8]})}),
        None,
        None,
        "8 moved to treat-as-withdraw",
    )
    change(
        r1,
        r2,
        lambda: edit_ok(r1, "replace", BGP, {MODULE: tree(member={DISCARD: [8]})}),
        False,
        True,
        "8 moved back to discard",
    )


def test_refused_while_bgpd_is_away(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.net.killRouterDaemons(["bgpd"])
    wait_for(backend(r1, present=False), "bgpd did not stop")
    data = {"group": [{"name": "G", WITHDRAW: [8]}]}
    edit_refused(r1, "merge", BGP, {MODULE: data}, BOTH, BGP)
    edit_refused(r1, "merge", BGP, {MODULE: REFUSED[2][0]}, FIXED, BGP)


def test_bgpd_starts_with_the_running_lists(tgen):
    "r2's discard 8 is what a new bgpd applies: the route comes without 8."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r1.net.startRouterDaemons(["bgpd"])
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd did not come back")
    wait_for(established(r2, R1), "r2 did not come back")
    wait_for(carries(r1, False, True), "the new bgpd took the route with 8")
