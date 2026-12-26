#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The prefix index of a route-map changes the speed of the map and nothing
else. r1 sends 10.1.0.0/24 and 10.2.0.0/24, r2 imports them through RM_IN:
entry 10 denies the routes of the prefix list DENIED, entry 20 permits the
rest. With optimization-disabled unset, true and false r2 has the same
routes, also after DENIED gets an entry and loses all of them.

Two maps that call each other are refused, whoever binds them.
"""

import json
import os

import pytest
from lib import policy_model
from lib import topotest
from lib.mgmt_edit import edit_ok, edit_refused
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

FIRST = "10.1.0.0/24"
SECOND = "10.2.0.0/24"
OPTIMIZATION = policy_model.at_route_map("RM_IN") + "/optimization-disabled"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, name, "frr.conf"), extra_daemons=[("bgpd", "--model")]
        )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def expect_routes(router, *prefixes):
    "The routes r2 has from r1 are prefixes, no other."

    def received():
        out = json.loads(router.vtysh_cmd("show bgp ipv4 unicast json"))
        return sorted(out.get("routes", {}))

    _, got = topotest.run_and_expect(received, sorted(prefixes), count=60, wait=0.5)
    assert got == sorted(prefixes)


def merge_list(router, *entries):
    edit_ok(
        router,
        "merge",
        policy_model.FILTERS,
        policy_model.filters(
            prefix_lists=[policy_model.prefix_list("ipv4", "DENIED", *entries)]
        ),
    )


def set_optimization(router, disabled):
    if disabled is None:
        edit_ok(router, "delete", OPTIMIZATION)
        return
    edit_ok(
        router,
        "merge",
        policy_model.ROUTE_MAPS,
        {
            policy_model.ROUTE_MAP: {
                "route-map": [{"name": "RM_IN", "optimization-disabled": disabled}]
            }
        },
    )


def check_lists(router):
    "The denied route is not there, and a change of the list is followed."
    expect_routes(router, SECOND)
    merge_list(router, policy_model.prefix(10, "permit", SECOND))
    expect_routes(router)
    edit_ok(router, "delete", policy_model.at_prefix_list("ipv4", "DENIED", 10))
    expect_routes(router, SECOND)
    # a list without an entry matches nothing
    edit_ok(router, "delete", policy_model.at_prefix_list("ipv4", "DENIED", 5))
    expect_routes(router, FIRST, SECOND)
    merge_list(router, policy_model.prefix(5, "permit", FIRST))
    expect_routes(router, SECOND)


def test_optimization_unset(tgen):
    check_lists(tgen.gears["r2"])


def test_optimization_disabled(tgen):
    r2 = tgen.gears["r2"]
    set_optimization(r2, True)
    check_lists(r2)


def test_optimization_enabled(tgen):
    r2 = tgen.gears["r2"]
    set_optimization(r2, False)
    check_lists(r2)


def test_optimization_unset_again(tgen):
    r2 = tgen.gears["r2"]
    set_optimization(r2, True)
    set_optimization(r2, None)
    check_lists(r2)


def test_circle_of_maps(tgen):
    "ONE calls TWO, TWO calls ONE: refused, though nothing binds them."
    r2 = tgen.gears["r2"]
    maps = [
        policy_model.route_map(name, policy_model.entry(10, "permit", call=called))
        for name, called in (("ONE", "TWO"), ("TWO", "ONE"))
    ]
    edit_refused(
        r2,
        "merge",
        policy_model.ROUTE_MAPS,
        policy_model.route_maps(*maps),
        "closes a circle of maps",
        policy_model.ROUTE_MAPS,
    )
    expect_routes(r2, SECOND)
