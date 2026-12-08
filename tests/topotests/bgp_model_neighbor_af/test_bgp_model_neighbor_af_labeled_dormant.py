#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Settings of the disabled IPv4 unicast of a neighbor that is in IPv4
labeled unicast only. Labeled unicast selects its routes in the unicast
RIB, but keep-pre-policy-routes and addpath receive are settings of the
wire family: those of unicast do not act on the labeled unicast session.

r2 (classic, AS 65002) exchanges IPv4 labeled unicast only with r1 and
sends it 203.0.113.0/24. r1 keeps the routes of r2 in both families.

- keep-pre-policy-routes removed from the disabled unicast: the stored
  routes of labeled unicast stay, so a new weight of labeled unicast,
  replayed from them, reaches the path; the session stays.
- addpath receive turned off in the disabled unicast: the session stays,
  r1 still announces receive in labeled unicast.
- keep-pre-policy-routes turned on again in the disabled unicast, with a
  new weight of labeled unicast: the weight reaches the path from the
  stored routes and the session stays (a peer without route refresh, which
  the unit case in test_bgp_session_hold.c drives, is not reset either).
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
    after_change,
    backend,
    classic,
    established,
    loads_ok,
    neighbor,
    path_from,
    put,
    session,
    start,
    tree_of,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PREFIX = "203.0.113.0/24"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def tree(unicast_keep=True, unicast_receive=None, weight=None):
    """r1's tree: r2 in IPv4 labeled unicast only, both families keeping
    r2's routes unless unicast_keep is False; unicast_receive: addpath
    receive of the disabled unicast; weight: of labeled unicast."""
    unicast = {"admin-state": "disable"}
    if unicast_keep:
        unicast["keep-pre-policy-routes"] = True
    if unicast_receive is not None:
        unicast["addpath"] = {"receive": unicast_receive}
    labeled = {"admin-state": "enable", "keep-pre-policy-routes": True}
    if weight is not None:
        labeled["weight"] = weight
    return tree_of(
        [
            {
                "address": R2,
                "remote-as": 65002,
                "address-family": {
                    "ipv4-unicast": unicast,
                    "ipv4-labeled-unicast": labeled,
                },
            }
        ]
    )


def weight_is(r1, want):
    "A check: r1's path of PREFIX from r2 has the weight want."

    def check():
        path = path_from(r1, PREFIX, R2)
        if path is None:
            return "r1 has no %s from r2" % PREFIX
        got = path.get("weight", 0)
        return None if got == want else "weight %s, not %s" % (got, want)

    return check


def labeled_rx_seen(r2):
    "A check: r2 sees r1 announce addpath receive in IPv4 labeled unicast."

    def check():
        caps = neighbor(r2, R1).get("neighborCapabilities")
        if caps is None:
            return "r2 shows no capabilities of r1"
        got = caps.get("addPath", {}).get("ipv4LabeledUnicast", {}).get("rxReceived")
        return None if got is True else "r2 sees receive %s" % got

    return check


def test_the_route_comes(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    wait_for(backend(r1), "bgpd is no backend of mgmtd")
    classic(
        r2,
        "router bgp 65002\n"
        " no bgp ebgp-requires-policy\n"
        " no bgp network import-check\n"
        " no bgp default ipv4-unicast\n"
        " neighbor %s remote-as 65001\n"
        " neighbor %s timers connect 1\n"
        " address-family ipv4 unicast\n"
        "  network %s\n"
        " exit-address-family\n"
        " address-family ipv4 labeled-unicast\n"
        "  neighbor %s activate\n"
        " exit-address-family\n" % (R1, R1, PREFIX, R1),
    )
    put(r1, tree())
    wait_for(established(r2, R1), "r2 never reached r1")
    wait_for(weight_is(r1, 0), "r2's route at r1")


def test_storage_removed_in_disabled_unicast(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)
    put(r1, tree(unicast_keep=False))
    after_change(r2, R1, before, False)
    before = session(r2, R1)
    put(r1, tree(unicast_keep=False, weight=77))
    wait_for(weight_is(r1, 77), "the weight of labeled unicast")
    after_change(r2, R1, before, False)


def test_receive_off_in_disabled_unicast(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)
    put(r1, tree(unicast_keep=False, unicast_receive=False, weight=77))
    after_change(r2, R1, before, False)
    wait_for(labeled_rx_seen(r2), "receive of labeled unicast")
    wait_for(weight_is(r1, 77), "r2's route after the change")


def test_storage_enabled_in_disabled_unicast(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)
    put(r1, tree(unicast_keep=True, unicast_receive=False, weight=88))
    wait_for(weight_is(r1, 88), "the weight of labeled unicast")
    after_change(r2, R1, before, False)
