#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The settings in a family of a neighbor of a view: the same owners and passes as
for the base instance, inside the view. r1 (bgpd --model) runs the base
instance (AS 65001, no neighbor) and the view v1 (AS 65010) with r2 (classic,
AS 65002, passive toward r1).

- weight through every state at the view's peer-group G and its member r2:
  what bgpd runs with in the view's block, r2's session untouched (the
  replay asks r2 by a ROUTE-REFRESH).
- One commit makes r2 internal to the view (remote-as 65010) and removes
  its as-override: accepted, and bgpd runs without as-override in the
  view. One pass removes it under the old sort, before the view's rows;
  after them bgpd refuses the removal on an internal session.
- route-reflector-client toward the external r2 of the view is refused by
  mgmtd, with the view's prefix, and changes nothing.
"""

import copy
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import edit_refused
from neighbor_af_lib import (
    INSTANCE,
    MODULE,
    R1,
    R2,
    TOP,
    after_change,
    backend,
    classic,
    established,
    family_lines,
    loads_ok,
    put,
    session,
    set_leaf,
    start,
    steps,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

VIEW = "v1"
VIEW_AS = 65010
VIEW_HEADER = "router bgp %s view %s" % (VIEW_AS, VIEW)
V4 = "address-family ipv4 unicast"
WEIGHT = "neighbor %s weight" % R2
OVERRIDE = "neighbor %s as-override" % R2
NOT_INTERNAL = (
    "view v1: neighbor 192.0.2.2: address-family/ipv4-unicast/route-reflector-client "
    "needs an internal session, this one is external"
)


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def view_tree(neighbors, groups=None):
    "r1's instance with the view v1 holding the neighbor and peer-group entries given."
    view = {
        "name": VIEW,
        "autonomous-system": VIEW_AS,
        "ebgp-requires-policy": False,
        "neighbor-defaults": {"timers": {"connect-retry": 1}},
        "neighbor": copy.deepcopy(neighbors),
    }
    if groups:
        view["peer-group"] = copy.deepcopy(groups)
    tree = copy.deepcopy(INSTANCE)
    tree["view"] = [view]
    return tree


def r2_alone(remote_as, family=None):
    "r1's tree with r2 alone in the view, remote-as remote_as, its ipv4-unicast family."
    entry = {"address": R2, "remote-as": remote_as}
    if family:
        entry["address-family"] = {"ipv4-unicast": family}
    return view_tree([entry])


def view_lines_are(router, want, prefix):
    """A check: of the lines of the view's IPv4 unicast block that start
    with prefix, bgpd prints exactly want (a list)."""

    def check():
        got = [
            line
            for line in family_lines(router, V4, VIEW_HEADER)
            if line.startswith(prefix)
        ]
        if got == want:
            return None
        return "view %s (%s): %s, not %s" % (VIEW, prefix, got, want)

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")
    classic(
        tgen.gears["r2"],
        "router bgp 65002\n"
        " no bgp ebgp-requires-policy\n"
        " no bgp network import-check\n"
        " neighbor %s remote-as %s\n"
        " neighbor %s timers connect 1\n"
        " neighbor %s passive\n" % (R1, VIEW_AS, R1, R1),
    )


def test_weight_steps_in_the_view(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    tree = view_tree(
        [{"address": R2, "peer-group": "G"}], [{"name": "G", "remote-as": 65002}]
    )
    view = tree["view"][0]
    put(r1, tree)
    wait_for(established(r2, R1), "r2 never reached the view", count=90)
    for layer, value, resolved in steps(100, 200):
        before = session(r2, R1)
        entry = view["peer-group"][0] if layer == "group" else view["neighbor"][0]
        set_leaf(entry, "address-family/ipv4-unicast/weight", value)
        put(r1, tree)
        want = [] if resolved is None else ["%s %s" % (WEIGHT, resolved)]
        wait_for(
            view_lines_are(r1, want, WEIGHT),
            "weight %s at %s" % (value, layer),
        )
        after_change(r2, R1, before, False)


def test_as_override_made_internal_in_the_view(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    put(r1, r2_alone(65002, {"as-override": True}))
    wait_for(established(r2, R1), "r2 never reached the view", count=90)
    wait_for(view_lines_are(r1, [OVERRIDE], OVERRIDE), "as-override in the view")

    put(r1, r2_alone(VIEW_AS))
    wait_for(view_lines_are(r1, [], OVERRIDE), "as-override still in the view")

    put(r1, r2_alone(65002))
    wait_for(established(r2, R1), "r2 did not come back", count=90)


def test_reflector_client_of_external_refused_in_the_view(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    put(r1, r2_alone(65002))
    wait_for(established(r2, R1), "r2 never reached the view", count=90)
    data = {
        MODULE: {
            "view": [
                {
                    "name": VIEW,
                    "neighbor": [
                        {
                            "address": R2,
                            "address-family": {
                                "ipv4-unicast": {"route-reflector-client": True}
                            },
                        }
                    ],
                }
            ]
        }
    }

    def unchanged():
        lines = family_lines(r1, V4, VIEW_HEADER)
        assert "neighbor %s route-reflector-client" % R2 not in lines, lines

    edit_refused(r1, "merge", TOP, data, NOT_INTERNAL, TOP, unchanged)
