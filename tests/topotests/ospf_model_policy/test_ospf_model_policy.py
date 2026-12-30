#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The policy helpers of the test library: policies and prefix lists go to mgmtd as
data of /policy, and ospfd takes them from there.

r1 redistributes its static routes 10.0.20.1/32 and 10.0.20.2/32 into
OSPF by the policy RM, which takes the routes of the prefix list PL (only
.1 at the start) and sets metric 50. The topology's JSON builds RM and PL
(a build); the tests change them with the helpers, delete them, and
reset_config_on_routers() brings the built state back. r2 observes.

    r1 --- r2
"""

import os

import pytest
from lib.common_config import (
    create_policy,
    delete_policy,
    reset_config_on_routers,
    start_topology,
)
from lib.policy_statements import (
    POLICY,
    entries,
    entry,
    found,
    networks,
    policy,
    prefix_list,
    running,
    statement,
)
from lib.topojson import build_config_from_json, create_tgen_from_json
from munet.testing.util import retry

pytestmark = [pytest.mark.ospfd, pytest.mark.mgmtd]

ONE, TWO = "10.0.20.1/32", "10.0.20.2/32"


@pytest.fixture(scope="module")
def tgen():
    tgen = create_tgen_from_json(__file__)
    start_topology(tgen)
    build_config_from_json(tgen)
    assert not tgen.routers_have_failure()
    yield tgen
    tgen.stop_topology()


def externals(router):
    """The external routes of router's OSPF: prefix to route type and metric.
    Fails on a show that is no dict."""
    out = router.vtysh_cmd("show ip ospf route json", isjson=True)
    assert isinstance(out, dict), "%s: %s" % (router.name, out)
    return {
        prefix: (route["routeType"], route.get("type2cost", route["cost"]))
        for prefix, route in out.items()
        if isinstance(route, dict) and route.get("routeType", "").startswith("N E")
    }


@retry(retry_timeout=60, retry_sleep=0.5)
def wait_externals(router, expected):
    got = externals(router)
    return (
        None if got == expected else "%s has %s, not %s" % (router.name, got, expected)
    )


def held(router, kind, name):
    "The object in mgmtd's running configuration, None when it is not there."
    return found(running(router), kind, name)


def test_the_build_reaches_ospfd(tgen):
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    assert networks(running(r1), "PL") == [ONE]
    assert entries(running(r1), "policy-statement", "RM") == ["listed"]
    assert wait_externals(r2, {ONE: ("N E2", 50)}) is None


# behind type 1 stands the default metric of 20 and the way to r1
def test_the_helpers_change_the_policy(tgen):
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    both = {"r1": {"policy": policy(prefix_list("PL", ONE, TWO))[POLICY]}}
    assert create_policy(tgen, both) is True
    assert networks(running(r1), "PL") == [ONE, TWO]
    assert wait_externals(r2, {ONE: ("N E2", 50), TWO: ("N E2", 50)}) is None

    # the policy as a whole is what the helper is given, the list stays
    type_1 = entry("listed", {"prefix-list": "PL"}, {"metric-type": "type-1"})
    one = {"r1": {"policy": policy(statement("RM", type_1))[POLICY]}}
    assert create_policy(tgen, one) is True
    assert held(r1, "policy-statement", "RM")["entry"] == [type_1]
    assert networks(running(r1), "PL") == [ONE, TWO]
    assert wait_externals(r2, {ONE: ("N E1", 30), TWO: ("N E1", 30)}) is None


def test_the_helpers_delete_the_policy(tgen):
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    alone = {"r1": {"policy": policy(prefix_list("PL", ONE))[POLICY]}}
    assert create_policy(tgen, alone) is True
    assert networks(running(r1), "PL") == [ONE]
    assert wait_externals(r2, {ONE: ("N E1", 30)}) is None

    assert delete_policy(tgen, {"r1": {"policy-statement": ["RM"]}}) is True
    assert held(r1, "policy-statement", "RM") is None
    assert networks(running(r1), "PL") == [ONE]
    assert wait_externals(r2, {}) is None


def test_a_refused_input_is_returned(tgen):
    r1 = tgen.gears["r1"]
    before = running(r1)
    bad = statement("BAD", entry("a", {"prefix-list": "NOWHERE"}))
    result = create_policy(tgen, {"r1": {"policy": policy(bad)[POLICY]}})
    assert result is not True and "NOWHERE" in result, result
    assert running(r1) == before


def test_a_reset_brings_the_build_back(tgen):
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    reset_config_on_routers(tgen)
    assert networks(running(r1), "PL") == [ONE]
    (listed,) = held(r1, "policy-statement", "RM")["entry"]
    assert listed["action"] == {"type": "accept", "metric": {"set": 50}}
    assert wait_externals(r2, {ONE: ("N E2", 50)}) is None


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
