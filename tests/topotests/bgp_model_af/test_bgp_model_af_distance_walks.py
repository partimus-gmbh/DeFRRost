#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A commit that changes the distance of a family and an entry of its
distance-by-source gives zebra the routes of the family once, after the
lists are in place, not once for the distance and once more for the
list. Read in r1's bgpd log with debug bgp zebra: each walk logs
"Announcing routes due to distance change afi/safi (1/1)"
(bgp_announce_routes_distance_update()), and in r1's zebra, where r2's
route 10.0.1.0/24 has the distance of the source entry of r2's address.

- distance external 50 and r2's source entry 60 in one commit: one walk,
  the route at 60.
- external 40 and the entry 70 in one commit: one walk, the route at 70.
- The distance alone (external 30): one walk; the entry alone (80): one
  walk.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lists_lib import R2, R2_PREFIX, start, up
from scalars_lib import (
    commit,
    distance_is,
    family,
    log_length,
    log_since,
    remove,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

NAMES = ("r1", "r2")
SOURCE = "%s/32" % R2
WALK = "Announcing routes due to distance change afi/safi (1/1)"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, NAMES)
    yield tgen
    tgen.stop_topology()


def ipv4(external=None, source=None):
    "IPv4 unicast with the eBGP distance external and r2's source entry source."
    data = {}
    if external is not None:
        data["distance"] = {"external": external}
    if source is not None:
        data["distance-by-source"] = [{"prefix": SOURCE, "distance": source}]
    return family("ipv4-unicast", data)


def walks_of(r1, data, want_distance):
    """Commit data, wait for r2's route at want_distance in r1's zebra: the
    walks of IPv4 unicast that bgpd logged for the commit."""
    at = log_length(r1)
    commit(r1, data)
    wait_for(distance_is(r1, R2_PREFIX, want_distance), "distance %d" % want_distance)

    def logged():
        return None if WALK in log_since(r1, at) else "no walk in r1's log"

    # the apply of the commit logs every walk it makes before it ends
    wait_for(logged, "the walk of the commit")
    return log_since(r1, at).count(WALK)


def test_the_sessions_come_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    up(tgen, NAMES)
    r1 = tgen.gears["r1"]
    wait_for(distance_is(r1, R2_PREFIX, 20), "r2's route at distance 20")
    r1.vtysh_cmd("debug bgp zebra")


def test_distance_and_source_in_one_commit(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    walks = walks_of(r1, ipv4(50, 60), 60)
    assert walks == 1, "%d walks for the distance and a new entry" % walks
    walks = walks_of(r1, ipv4(40, 70), 70)
    assert walks == 1, "%d walks for the distance and the entry changed" % walks


def test_distance_or_source_alone(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    walks = walks_of(r1, ipv4(external=30), 70)
    assert walks == 1, "%d walks for the distance alone" % walks
    walks = walks_of(r1, ipv4(source=80), 80)
    assert walks == 1, "%d walks for the entry alone" % walks

    remove(r1, "ipv4-unicast/distance-by-source[prefix='%s']" % SOURCE)
    remove(r1, "ipv4-unicast/distance")
    wait_for(distance_is(r1, R2_PREFIX, 20), "back at distance 20")
