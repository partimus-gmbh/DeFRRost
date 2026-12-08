#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The policy helpers of the test library with model=True: route-maps,
prefix-lists and community lists go to mgmtd as model data, and ospfd and
zebra take them from there.

r1 redistributes its static routes 10.0.20.1/32 and 10.0.20.2/32 into
OSPF through the route-map RM, which matches the prefix-list PL (only
.1 at the start) and sets metric 50. The topology's JSON builds RM and PL
(a build); the tests change them with the helpers, delete them, and
reset_config_on_routers() brings the built state back. r2 observes.

    r1 --- r2
"""

import os

import pytest
from lib.common_config import (
    create_bgp_community_lists,
    create_prefix_lists,
    create_route_maps,
    delete_route_maps,
    reset_config_on_routers,
    start_topology,
)
from lib.policy_model import BGP_POLICY, FILTER, ROUTE_MAP, identity, running
from lib.topojson import build_config_from_json, create_tgen_from_json
from munet.testing.util import retry

pytestmark = [pytest.mark.ospfd, pytest.mark.mgmtd]

ONE, TWO = "10.0.20.1/32", "10.0.20.2/32"


@pytest.fixture(scope="module")
def tgen():
    tgen = create_tgen_from_json(__file__)
    start_topology(tgen)
    build_config_from_json(tgen, model=True)
    assert not tgen.routers_have_failure()
    yield tgen
    tgen.stop_topology()


def externals(router):
    """The external routes of router's OSPF: prefix to route type. Fails
    on a show that is no dict."""
    out = router.vtysh_cmd("show ip ospf route json", isjson=True)
    assert isinstance(out, dict), "%s: %s" % (router.name, out)
    return {
        prefix: route["routeType"]
        for prefix, route in out.items()
        if isinstance(route, dict) and route.get("routeType", "").startswith("N E")
    }


@retry(retry_timeout=60, retry_sleep=0.5)
def wait_externals(router, expected):
    got = externals(router)
    return (
        None if got == expected else "%s has %s, not %s" % (router.name, got, expected)
    )


def ospfd_maps(router):
    "The route-maps ospfd shows."
    out = router.vtysh_cmd("show route-map json", isjson=True, daemon="ospfd")
    assert isinstance(out, dict) and "ospfd" in out, "%s: %s" % (router.name, out)
    return out["ospfd"]


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_ospfd_map(router, name, present):
    maps = ospfd_maps(router)
    return None if (name in maps) == present else "ospfd shows %s" % maps


def entries(router, module, kind, name):
    "The entries of list or map name in mgmtd's running data, None for none."
    for obj in running(router, module).get(kind, []):
        if obj["name"] == name:
            return obj.get("entry", [])
    return None


def sequences(router, module, kind, name):
    found = entries(router, module, kind, name)
    return None if found is None else sorted(e["sequence"] for e in found)


def test_the_build_reaches_ospfd(tgen):
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    assert sequences(r1, FILTER, "prefix-list", "PL") == [10]
    assert sequences(r1, ROUTE_MAP, "route-map", "RM") == [10]
    assert wait_ospfd_map(r1, "RM", True) is None
    assert wait_externals(r2, {ONE: "N E2"}) is None


def test_the_helpers_change_the_policy(tgen):
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    plist = {
        "r1": {
            "prefix_lists": {
                "ipv4": {
                    "PL": [{"seqid": 20, "network": TWO, "action": "permit"}],
                }
            }
        }
    }
    assert create_prefix_lists(tgen, plist, model=True) is True
    assert sequences(r1, FILTER, "prefix-list", "PL") == [10, 20]
    assert wait_externals(r2, {ONE: "N E2", TWO: "N E2"}) is None

    # a clause more for the entry: the match and the metric stay
    rmap = {
        "r1": {
            "route_maps": {
                "RM": [
                    {"action": "permit", "seq_id": 10, "set": {"metric-type": "type-1"}}
                ]
            }
        }
    }
    assert create_route_maps(tgen, rmap, model=True) is True
    (entry,) = entries(r1, ROUTE_MAP, "route-map", "RM")
    assert len(entry["match-condition"]) == 1
    assert sorted(identity(c["action"]) for c in entry["set-action"]) == [
        "frr-ospf-route-map:metric-type",
        "frr-route-map:set-metric",
    ]
    assert wait_externals(r2, {ONE: "N E1", TWO: "N E1"}) is None

    for value in ("1:1", "2:2", "1:1"):
        clist = {
            "r1": {
                "bgp_community_lists": [
                    {
                        "community_type": "standard",
                        "action": "permit",
                        "name": "C",
                        "value": value,
                    }
                ]
            }
        }
        assert create_bgp_community_lists(tgen, clist, model=True) is True
    assert sequences(r1, BGP_POLICY, "community-list", "C") == [5, 10]


def test_the_helpers_delete_the_policy(tgen):
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    plist = {
        "r1": {
            "prefix_lists": {
                "ipv4": {
                    "PL": [
                        {
                            "seqid": 20,
                            "network": TWO,
                            "action": "permit",
                            "delete": True,
                        }
                    ],
                }
            }
        }
    }
    assert create_prefix_lists(tgen, plist, model=True) is True
    assert sequences(r1, FILTER, "prefix-list", "PL") == [10]
    assert wait_externals(r2, {ONE: "N E1"}) is None

    for value, left in (("1:1", [10]), ("2:2", None)):
        clist = {
            "r1": {
                "bgp_community_lists": [
                    {
                        "community_type": "standard",
                        "action": "permit",
                        "name": "C",
                        "value": value,
                        "delete": True,
                    }
                ]
            }
        }
        assert create_bgp_community_lists(tgen, clist, model=True) is True
        assert sequences(r1, BGP_POLICY, "community-list", "C") == left

    assert delete_route_maps(tgen, {"r1": {"route_maps": ["RM"]}}, model=True) is True
    assert entries(r1, ROUTE_MAP, "route-map", "RM") is None
    assert wait_ospfd_map(r1, "RM", False) is None
    assert wait_externals(r2, {}) is None


def test_a_refused_input_is_returned(tgen):
    r1 = tgen.gears["r1"]
    rmap = {
        "r1": {"route_maps": {"BAD": [{"action": "permit", "set": {"origin": "IGP"}}]}}
    }
    result = create_route_maps(tgen, rmap, model=True)
    assert result is not True and "not built" in result, result
    assert entries(r1, ROUTE_MAP, "route-map", "BAD") is None


def test_a_reset_brings_the_build_back(tgen):
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    reset_config_on_routers(tgen)
    assert sequences(r1, FILTER, "prefix-list", "PL") == [10]
    (entry,) = entries(r1, ROUTE_MAP, "route-map", "RM")
    assert [identity(c["action"]) for c in entry["set-action"]] == [
        "frr-route-map:set-metric"
    ]
    assert wait_ospfd_map(r1, "RM", True) is None
    assert wait_externals(r2, {ONE: "N E2"}) is None


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
