#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
distance-by-source of an instance in a model bgpd, read as the distance of
r2's route 10.0.1.0/24 in r1's zebra.

- An entry of r2's address, distance 50, then 60 (written in place): the
  route at that distance; the entry removed: 20, the eBGP default.
- Per instance: a view with an entry of the same address and another
  distance leaves the base instance's distance, also when r2 announces
  the route again; the view removed, the base instance keeps its entry
  (each instance has its own table).
- The tree reached live is the one of a cold start (same_tree()).
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import config, edit_ok
from af_lib import TOP, commit_top
from lists_lib import R2, R2_PREFIX, TOPOLOGY, start, up
from scalars_lib import (
    commit,
    distance_is,
    family,
    family_lines,
    lines_are,
    remove,
    same_tree,
    wait_for,
    zebra_route,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

NAMES = ("r1", "r2")
V4 = "address-family ipv4 unicast"
SOURCE = "%s/32" % R2
SOURCE_PATH = "ipv4-unicast/distance-by-source[prefix='%s']" % SOURCE


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, NAMES)
    yield tgen
    tgen.stop_topology()


def source(prefix, distance):
    return {"distance-by-source": [{"prefix": prefix, "distance": distance}]}


def view(data):
    "The view v1 with AS 65010 and data in its IPv4 unicast."
    return {
        "view": [
            {
                "name": "v1",
                "autonomous-system": 65010,
                "address-family": {"ipv4-unicast": data},
            }
        ]
    }


def r2_announces_again(tgen):
    "r2 withdraws its route and announces it again: r1's zebra gets it anew."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    lines = "configure terminal\nrouter bgp 65002\naddress-family ipv4 unicast\n"
    config(r2, lines + "no network %s\n" % R2_PREFIX)

    def gone():
        return None if not zebra_route(r1, R2_PREFIX) else "r2's route still at r1"

    wait_for(gone, "r2's route withdrawn")
    config(r2, lines + "network %s\n" % R2_PREFIX)


def test_the_sessions_come_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    up(tgen, NAMES)
    wait_for(distance_is(tgen.gears["r1"], R2_PREFIX, 20), "r2's route at distance 20")


def test_set_changed_removed(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit(r1, family("ipv4-unicast", source(SOURCE, 50)))
    wait_for(distance_is(r1, R2_PREFIX, 50), "distance 50")
    wait_for(lines_are(r1, V4, ["distance 50 %s" % SOURCE], "distance"), "in bgpd")
    commit(r1, family("ipv4-unicast", source(SOURCE, 60)))
    wait_for(distance_is(r1, R2_PREFIX, 60), "distance 60")
    remove(r1, SOURCE_PATH)
    wait_for(distance_is(r1, R2_PREFIX, 20), "removed: distance 20")
    wait_for(lines_are(r1, V4, [], "distance"), "removed from bgpd")


def test_per_instance(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit(r1, family("ipv4-unicast", source(SOURCE, 60)))
    wait_for(distance_is(r1, R2_PREFIX, 60), "the base instance's 60")
    commit_top(r1, view(source(SOURCE, 70)))
    wait_for(
        lines_are(
            r1, V4, ["distance 70 %s" % SOURCE], "distance", "router bgp 65010 view v1"
        ),
        "the view's entry in bgpd",
    )
    r2_announces_again(tgen)
    wait_for(distance_is(r1, R2_PREFIX, 60), "the view leaves the base's 60")

    edit_ok(r1, "remove", TOP + "/view[name='v1']")
    wait_for(lines_are(r1, V4, ["distance 60 %s" % SOURCE], "distance"), "base kept")
    r2_announces_again(tgen)
    wait_for(distance_is(r1, R2_PREFIX, 60), "the view removed, the base keeps 60")


def test_the_same_tree_after_a_cold_start(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    remove(r1, SOURCE_PATH)
    commit(r1, family("ipv4-unicast", source("192.0.2.0/24", 80)))
    wait_for(distance_is(r1, R2_PREFIX, 80), "distance 80")

    def observe():
        return {
            "bgpd": [l for l in family_lines(r1, V4) if l.startswith("distance")],
            "zebra": zebra_route(r1, R2_PREFIX).get("distance"),
        }

    same_tree(tgen, observe, "distance-by-source", NAMES, topology=TOPOLOGY)
