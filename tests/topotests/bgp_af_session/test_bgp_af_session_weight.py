# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
An inbound change toward a peer that can replay nothing resets the session,
once.

r2 (AS 65002) sends r1 (AS 65001) 10.98.0.0/24 and negotiates no
capability (dont-capability-negotiate): no route refresh. r1 keeps no
routes of r2 (no soft-reconfiguration inbound) and gives r2's routes
weight 100.

- Weight 200: r2 gets one Cease "other configuration change" (06/06), the
  session comes up once more, r1 holds the route with weight 200. Before,
  the policy path returned without a replay and the route kept 100.
- Weight removed: the same, the route with weight 0.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from session import configure, established, neighbor, start, stat, vtysh_json, wait_for

pytestmark = [pytest.mark.bgpd]

PREFIX = "10.98.0.0/24"


@pytest.fixture(scope="module")
def tgen(request):
    "r1 and r2 on one switch, each with its configuration of weight/."
    tgen = start(request, "weight", ("r1", "r2"))
    yield tgen
    tgen.stop_topology()


def weight_is(tgen, weight):
    """
    A check: r1 holds r2's route with weight. The detail JSON has no
    "weight" key for weight 0 (route_vty_out_detail() prints it only when
    it is not 0), so a path without the key holds weight 0.
    """

    def check():
        route = vtysh_json(tgen.gears["r1"], "show bgp ipv4 unicast %s json" % PREFIX)
        paths = route.get("paths", [])
        if len(paths) != 1:
            return "%d paths at r1" % len(paths)
        peer = paths[0].get("peer", {}).get("peerId")
        if peer != "10.0.4.2":
            return "the path at r1 is from %s, not 10.0.4.2" % peer
        got = paths[0].get("weight", 0)
        if got != weight:
            return "weight %s at r1, not %d" % (got, weight)
        return None

    return check


def one_reset(tgen, established_before, notifications_before):
    "A check: r2 got one more NOTIFICATION, 06/06, and the session is up once more."

    def check():
        r2 = tgen.gears["r2"]
        if established(r2, "10.0.4.1")() is not None:
            return "r2's session is not up"
        got = (
            stat(r2, "10.0.4.1", "connectionsEstablished"),
            stat(r2, "10.0.4.1", "notificationsRecv"),
            neighbor(r2, "10.0.4.1").get("lastErrorCodeSubcode"),
        )
        want = (established_before + 1, notifications_before + 1, "0606")
        if got != want:
            return "established, NOTIFICATIONs, last code %s, not %s" % (got, want)
        return None

    return check


def counts(tgen):
    "r2's sessions established and NOTIFICATIONs received."
    r2 = tgen.gears["r2"]
    return (
        stat(r2, "10.0.4.1", "connectionsEstablished"),
        stat(r2, "10.0.4.1", "notificationsRecv"),
    )


def test_converged(tgen):
    "r1 holds the route with weight 100, r2 sent no route refresh capability."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    wait_for(established(tgen.gears["r1"], "10.0.4.2"), "r1's session")
    wait_for(weight_is(tgen, 100), "the first weight")
    caps = neighbor(tgen.gears["r1"], "10.0.4.2").get("neighborCapabilities", {})
    assert caps.get("routeRefresh") in (None, "advertised"), caps


def test_weight_changed(tgen):
    "Weight 200: one reset, the route with weight 200."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    before = counts(tgen)
    assert None not in before, "no counts at r2"
    configure(
        tgen.gears["r1"],
        "router bgp 65001",
        "address-family ipv4 unicast",
        "neighbor 10.0.4.2 weight 200",
    )
    wait_for(one_reset(tgen, *before), "one reset for the new weight")
    wait_for(weight_is(tgen, 200), "the new weight")


def test_weight_removed(tgen):
    "Weight removed: one reset, the route with weight 0."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    before = counts(tgen)
    configure(
        tgen.gears["r1"],
        "router bgp 65001",
        "address-family ipv4 unicast",
        "no neighbor 10.0.4.2 weight",
    )
    wait_for(one_reset(tgen, *before), "one reset for the removed weight")
    wait_for(weight_is(tgen, 0), "the weight removed")
