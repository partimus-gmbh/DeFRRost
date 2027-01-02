#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A family is activated through peer_activate() also when a new neighbor
takes it from the instance's default (neighbor-defaults admin-state of
IPv4 labeled unicast), and the deletion of
the last labeled unicast neighbor ends the allocation of labels for new
routes as a deactivation does (bgp_afi_safi_release(), bgpd/bgpd.c).

r1 has no IPv4 unicast default and the labeled unicast default. Its first
neighbor, r2, takes labeled unicast from that default: r1 allocates
labels, r2 receives r1's route with a label (implicit null, 3, for a
route of r1's own: bgp_lu_need_null_label()). Then the
neighbor is deleted: r1 allocates no label for a route it makes
afterwards.

Not shown here: the label r1 assigned to its first route before the
deletion. An implicit null assigned locally is neither requested nor
registered, the release does not take it back, and r1 still shows it
(localLabel). It was so before too; out of scope.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from peer_defaults_lib import (
    R1,
    R2,
    bgp_merge,
    bgp_remove,
    established,
    loads_ok,
    start,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ROUTE = "10.0.1.0/24"
LATER = "10.0.9.0/24"
# MPLS_LABEL_IMPLICIT_NULL, lib/mpls.h
IMPLICIT_NULL = 3


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def route(router, family, prefix):
    "router's answer about prefix in family (show bgp <family> X json)."
    return json.loads(router.vtysh_cmd("show bgp %s %s json" % (family, prefix)))


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)


def test_the_first_neighbor_gets_labels(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    bgp_merge(
        r2,
        {
            "autonomous-system": 65002,
            "ebgp-requires-policy": False,
            "network-requires-rib-route": False,
            "neighbor-defaults": {
                "address-family": {"ipv4-unicast": {"admin-state": "disable"}}
            },
            "neighbor": [
                {
                    "address": R1,
                    "remote-as": 65001,
                    "timers": {"connect-retry": 1},
                    "address-family": {
                        "ipv4-labeled-unicast": {"admin-state": "enable"}
                    },
                }
            ],
        },
    )
    bgp_merge(
        r1,
        {
            "autonomous-system": 65001,
            "ebgp-requires-policy": False,
            "network-requires-rib-route": False,
            "neighbor-defaults": {
                "address-family": {
                    "ipv4-unicast": {"admin-state": "disable"},
                    "ipv4-labeled-unicast": {"admin-state": "enable"},
                }
            },
            "address-family": {"ipv4-unicast": {"network": [{"prefix": ROUTE}]}},
        },
    )
    bgp_merge(
        r1,
        {
            "neighbor": [
                {"address": R2, "remote-as": 65002, "timers": {"connect-retry": 1}}
            ]
        },
    )
    wait_for(established(r2, R1), "r2 never reached r1")

    def labeled():
        paths = route(r2, "ipv4 labeled-unicast", ROUTE).get("paths", [])
        labels = [path.get("remoteLabels") for path in paths]
        if [IMPLICIT_NULL] in labels:
            return None
        return "r2's labels of %s: %s" % (ROUTE, labels)

    wait_for(labeled, "r2 never got r1's route with a label")


def test_no_label_for_a_route_after_the_last_neighbor(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    bgp_remove(r1, "/neighbor[address='%s']" % R2)
    bgp_merge(
        r1, {"address-family": {"ipv4-unicast": {"network": [{"prefix": LATER}]}}}
    )

    def selected():
        # the label is decided where the best path is (bgp_process_main_one())
        for path in route(r1, "ipv4 unicast", LATER).get("paths", []):
            if path.get("bestpath", {}).get("overall"):
                return None
        return "r1 has no best path for %s" % LATER

    wait_for(selected, "r1 never selected %s" % LATER)
    got = route(r1, "ipv4 unicast", LATER)
    assert "localLabel" not in got, "r1 allocated a label: %s" % got
