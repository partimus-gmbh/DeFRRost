#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A prefix list that an entry of a policy asks is followed when it changes. r1
sends 10.1.0.0/24 and 10.2.0.0/24, r2 imports them through RM_IN: entry 10
rejects the routes of the prefix list DENIED, entry 20 accepts the rest, also
after DENIED gets a prefix and loses all of them.

Two policies that ask each other are refused, whoever binds them.
"""

import json
import os

import pytest
from lib.policy_statements import (
    ROOT,
    at_prefix_list,
    entry,
    policy,
    prefix_list,
    statement,
)
from lib import topotest
from lib.mgmt_edit import edit_ok, edit_refused
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

FIRST = "10.1.0.0/24"
SECOND = "10.2.0.0/24"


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
        ROOT,
        policy(prefix_list("DENIED", *entries)),
    )


def test_list_is_followed(tgen):
    "The denied route is not there, and a change of the list is followed."
    router = tgen.gears["r2"]
    expect_routes(router, SECOND)
    merge_list(router, SECOND)
    expect_routes(router)
    edit_ok(router, "delete", at_prefix_list("DENIED", SECOND))
    expect_routes(router, SECOND)
    # a list without an entry matches nothing
    edit_ok(router, "delete", at_prefix_list("DENIED", FIRST))
    expect_routes(router, FIRST, SECOND)
    merge_list(router, FIRST)
    expect_routes(router, SECOND)


def test_circle_of_policies(tgen):
    "ONE asks TWO, TWO asks ONE: refused, though nothing binds them."
    r2 = tgen.gears["r2"]
    circle = [
        statement(name, entry(10, {"policy": asked}))
        for name, asked in (("ONE", "TWO"), ("TWO", "ONE"))
    ]
    edit_refused(
        r2,
        "merge",
        ROOT,
        policy(*circle),
        "The policy that is asked here asks this one: a circle.",
        ROOT,
    )
    expect_routes(r2, SECOND)
