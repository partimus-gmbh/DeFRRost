#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The settings of a neighbor in a family that bgpd takes by the sort of the
session: as-override and remove-private-as
(external only), route-reflector-client (internal only).

r2 (classic, AS 65002) is passive toward r1: r1's connection is the only
one, so no collision Cease adds to what r2 counts.

- One commit makes the external r2 internal (remote-as 65001) and removes
  its as-override: accepted; r2 gets one Cease "other configuration
  change" (6/6) and no second one while r1 keeps refusing r2's OPEN (2/2,
  r2 is still AS 65002); r1 runs without as-override. Before pass R the
  removal came after the new sort: bgpd refused it and kept the flag.
- as-override and remove-private-as through every state at the
  peer-group G and its member r2: what bgpd runs with; no change touches
  the session (they act on what r1 sends).
- route-reflector-client toward the external r2 is refused by mgmtd, with
  bgpd running and with bgpd stopped, and changes nothing.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import config_loads_ok, edit_refused
from neighbor_af_lib import (
    BGP,
    MODULE,
    R1,
    R2,
    after_change,
    backend,
    classic_peer,
    entry_of,
    established,
    family_lines,
    lines_are,
    loads_ok,
    log_length,
    log_since,
    put,
    session,
    set_leaf,
    start,
    steps,
    tree_of,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

V4 = "address-family ipv4 unicast"
OVERRIDE = "neighbor %s as-override" % R2
PRIVATE = "neighbor %s remove-private-AS" % R2
CEASE_CHANGE = "received from neighbor %s 6/6" % R1
BAD_PEER_AS = "received from neighbor %s 2/2" % R1
NOT_INTERNAL = (
    "l3vpn default: neighbor 192.0.2.2: "
    "address-family/ipv4-unicast/route-reflector-client "
    "needs an internal session, this one is external"
)


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def r2_alone(remote_as, family=None):
    "r1's tree with r2 alone, remote-as remote_as, its ipv4-unicast family."
    entry = {"address": R2, "remote-as": remote_as}
    if family:
        entry["address-family"] = {"ipv4-unicast": family}
    return tree_of([entry])


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")
    classic_peer(tgen.gears["r2"], 65002, R1, " neighbor %s passive\n" % R1)


def test_as_override_made_internal(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    put(r1, r2_alone(65002, {"as-override": True}))
    wait_for(established(r2, R1), "r2 never reached r1")
    wait_for(lines_are(r1, V4, [OVERRIDE], OVERRIDE), "as-override in bgpd")

    at = log_length(r2)
    put(r1, r2_alone(65001))
    wait_for(lines_are(r1, V4, [], OVERRIDE), "as-override still in bgpd")

    def one_cease():
        lines = log_since(r2, at)
        cease = [line for line in lines if CEASE_CHANGE in line]
        refused = [line for line in lines if BAD_PEER_AS in line]
        if len(cease) != 1:
            return "r2 logged %d Ceases of r1: %s" % (len(cease), cease)
        # r1 connected again and refused r2's AS: no later Cease can come
        if len(refused) < 2:
            return "r1 refused r2's OPEN %d times so far" % len(refused)
        return None

    wait_for(one_cease, "not one Cease at r2")

    put(r1, r2_alone(65002))
    wait_for(established(r2, R1), "r2 did not come back")


def test_as_override_steps(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    tree = tree_of(
        [{"address": R2, "peer-group": "G"}], [{"name": "G", "remote-as": 65002}]
    )
    put(r1, tree)
    wait_for(established(r2, R1), "r2 never reached r1 as a member of G")
    for layer, value, resolved in steps(True, False):
        before = session(r2, R1)
        set_leaf(
            entry_of(tree, layer), "address-family/ipv4-unicast/as-override", value
        )
        put(r1, tree)
        wait_for(
            lines_are(r1, V4, [OVERRIDE] if resolved else [], OVERRIDE),
            "as-override %s at %s" % (value, layer),
        )
        after_change(r2, R1, before, False)


def test_remove_private_as_steps(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    lines = {
        None: [],
        "all": [PRIVATE + " all"],
        "if-only-private": [PRIVATE],
        "replace-if-only-private": [PRIVATE + " replace-AS"],
        "replace-all": [PRIVATE + " all replace-AS"],
    }
    tree = tree_of(
        [{"address": R2, "peer-group": "G"}], [{"name": "G", "remote-as": 65002}]
    )
    path = "address-family/ipv4-unicast/remove-private-as"
    walk = steps("all", "if-only-private") + [
        ("neighbor", "replace-if-only-private", "replace-if-only-private"),
        ("neighbor", "replace-all", "replace-all"),
        ("neighbor", None, None),
    ]
    for layer, value, resolved in walk:
        before = session(r2, R1)
        set_leaf(entry_of(tree, layer), path, value)
        put(r1, tree)
        wait_for(
            lines_are(r1, V4, lines[resolved], PRIVATE),
            "remove-private-as %s at %s" % (value, layer),
        )
        after_change(r2, R1, before, False)


def test_reflector_client_of_external_refused(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    put(r1, r2_alone(65002))
    wait_for(established(r2, R1), "r2 never reached r1")
    data = {
        MODULE: {
            "neighbor": [
                {
                    "address": R2,
                    "address-family": {
                        "ipv4-unicast": {"route-reflector-client": True}
                    },
                }
            ]
        }
    }

    def unchanged():
        lines = family_lines(r1, V4)
        assert "neighbor %s route-reflector-client" % R2 not in lines, lines

    edit_refused(r1, "merge", BGP, data, NOT_INTERNAL, BGP, unchanged)

    # the same refusal from mgmtd alone, with bgpd stopped
    r1.net.killRouterDaemons(["bgpd"])
    wait_for(backend(r1, present=False), "bgpd did not stop")
    edit_refused(r1, "merge", BGP, data, NOT_INTERNAL, BGP)
    r1.net.startRouterDaemons(["bgpd"])
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd did not come back")
    wait_for(established(r2, R1), "r2 did not come back")
    unchanged()
