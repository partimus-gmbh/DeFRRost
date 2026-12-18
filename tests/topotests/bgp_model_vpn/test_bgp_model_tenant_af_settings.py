#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A model bgpd applies the families of the BGP of
a tenant (the scalars and the lists) through the code of the base instance and
the views, the instance a parameter (bgp_model_af_apply()).

Topology tenant_af/ (tenant_af_lib.py): r1 with the base instance, RED
and BLUE; r2 the base instance's neighbor.

- Each scalar and list of a tenant's family, written, written with
  another value (the other state of an on/off leaf) and removed: the line
  of the classic writer in RED's family block of what bgpd runs with; the
  blocks of the base instance and of BLUE stay as they were.
- Networks and aggregates in RED, BLUE and the base instance: an
  aggregate is a route of its own instance's VRF in zebra (a blackhole),
  in no other VRF; r2 gets the base instance's aggregate, never a
  tenant's route. The distance of RED's family is the distance of RED's
  aggregate in zebra's table of red, the base instance's and BLUE's stay;
  removed, the one from before. A network removed takes its aggregate
  with it.
- The tree reached by the live commits is the one of a restart of bgpd
  and of a cold start of r1 (same_tree()).

What a CE of RED sees (networks, backdoor, aggregates with and without
summary-only, redistribution with its metric, dampening of a route a CE
flaps, distance-by-source of a CE's address, the CEs' tables after a
cold start) is asked at the CEs in test_bgp_model_tenant_af_ce.py. What
stays here: bgpd's state text for every row (also the multicast
families and the settings no CE can see: maximum-paths, UPA,
prefer-global-next-hop), zebra's VRF tables and BLUE beside RED.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../bgp_model_af"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import edit_ok
from scalars_lib import same_tree
from tenant_af_lib import (
    NAMES,
    BLUE,
    RED,
    TOPOLOGY,
    V4,
    V4M,
    V6,
    V6M,
    bgp_has,
    bgp_routes,
    commit_tenant,
    family_lines,
    lines_are,
    remove_tenant,
    start,
    up,
    zebra_distance,
    zebra_has,
)
from tenant_lib import BASE, BGP, blocks, wait_for

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd, pytest.mark.staticd]

DAMP = {
    "enabled": True,
    "half-life": 5,
    "reuse-threshold": 1000,
    "suppress-threshold": 1500,
    "max-suppress-time": 20,
}

# Per case: its id, the family, the start of the lines of the classic
# writer it shows in, the data written first and its lines, the data
# written then and its lines, and the node removed at the end (below the
# family), after which no line starts with start.
SCALARS = [
    (
        "maximum-paths-ebgp",
        "ipv4-unicast",
        V4,
        "maximum-paths",
        {"maximum-paths": {"ebgp": 1}},
        ["maximum-paths 1"],
        {"maximum-paths": {"ebgp": 2}},
        ["maximum-paths 2"],
        "maximum-paths",
    ),
    (
        "maximum-paths-ibgp-cluster-length",
        "ipv4-unicast",
        V4,
        "maximum-paths",
        {"maximum-paths": {"ibgp": 1, "ibgp-equal-cluster-length": True}},
        ["maximum-paths ibgp 1 equal-cluster-length"],
        {"maximum-paths": {"ibgp": 1, "ibgp-equal-cluster-length": False}},
        ["maximum-paths ibgp 1"],
        "maximum-paths",
    ),
    (
        "dampening-enabled",
        "ipv4-unicast",
        V4,
        "bgp dampening",
        {"dampening": {"enabled": True}},
        ["bgp dampening"],
        {"dampening": {"enabled": False}},
        [],
        "dampening",
    ),
    (
        "dampening-values",
        "ipv4-multicast",
        V4M,
        "bgp dampening",
        {"dampening": DAMP},
        ["bgp dampening 5 1000 1500 20"],
        {"dampening": dict(DAMP, **{"half-life": 6})},
        ["bgp dampening 6 1000 1500 20"],
        "dampening",
    ),
    (
        "distance",
        "ipv4-unicast",
        V4,
        "distance bgp",
        {"distance": {"external": 30}},
        ["distance bgp 30 200 200"],
        {"distance": {"external": 20}},
        [],
        "distance",
    ),
    (
        "prefer-global-next-hop",
        "ipv6-unicast",
        V6,
        "nexthop",
        {"prefer-global-next-hop": True},
        ["nexthop prefer-global"],
        {"prefer-global-next-hop": False},
        [],
        "prefer-global-next-hop",
    ),
    (
        "prefer-global-next-hop-multicast",
        "ipv6-multicast",
        V6M,
        "nexthop",
        {"prefer-global-next-hop": True},
        ["nexthop prefer-global"],
        {"prefer-global-next-hop": False},
        [],
        "prefer-global-next-hop",
    ),
    (
        "upa-originate",
        "ipv4-unicast",
        V4,
        "upa",
        {"unreachable-prefix-announcement": {"originate-for-all-prefixes": True}},
        ["upa originate-all"],
        {"unreachable-prefix-announcement": {"originate-for-all-prefixes": False}},
        [],
        "unreachable-prefix-announcement",
    ),
    (
        "upa-drop-maximum",
        "ipv6-unicast",
        V6,
        "upa",
        {"unreachable-prefix-announcement": {"drop": True, "maximum-routes": 5}},
        ["upa drop", "upa max-routes 5"],
        {"unreachable-prefix-announcement": {"drop": False, "maximum-routes": 6}},
        ["upa max-routes 6"],
        "unreachable-prefix-announcement",
    ),
    (
        "distance-by-source",
        "ipv4-unicast",
        V4,
        "distance 9",
        {"distance-by-source": [{"prefix": "192.0.2.0/24", "distance": 90}]},
        ["distance 90 192.0.2.0/24"],
        {"distance-by-source": [{"prefix": "192.0.2.0/24", "distance": 95}]},
        ["distance 95 192.0.2.0/24"],
        "distance-by-source[prefix='192.0.2.0/24']",
    ),
    (
        "network-backdoor",
        "ipv4-multicast",
        V4M,
        "network",
        {"network": [{"prefix": "10.83.1.0/24", "backdoor": True}]},
        ["network 10.83.1.0/24 backdoor"],
        {"network": [{"prefix": "10.83.1.0/24", "backdoor": False}]},
        ["network 10.83.1.0/24"],
        "network[prefix='10.83.1.0/24']",
    ),
    (
        "aggregate-summary-only",
        "ipv6-unicast",
        V6,
        "aggregate-address",
        {"aggregate": [{"prefix": "2001:db8:83::/48", "summary-only": True}]},
        ["aggregate-address 2001:db8:83::/48 summary-only"],
        {"aggregate": [{"prefix": "2001:db8:83::/48", "summary-only": False}]},
        ["aggregate-address 2001:db8:83::/48"],
        "aggregate[prefix='2001:db8:83::/48']",
    ),
    (
        "redistribute-ospf-instance",
        "ipv4-unicast",
        V4,
        "redistribute",
        {"redistribute-ospf-instance": [{"instance": 2, "metric": 5}]},
        ["redistribute ospf 2 metric 5"],
        {"redistribute-ospf-instance": [{"instance": 2, "metric": 6}]},
        ["redistribute ospf 2 metric 6"],
        "redistribute-ospf-instance[instance='2']",
    ),
    (
        "redistribute-table",
        "ipv4-unicast",
        V4,
        "redistribute",
        {"redistribute-table": [{"table-id": 10, "metric": 5}]},
        ["redistribute table 10 metric 5"],
        {"redistribute-table": [{"table-id": 10, "metric": 6}]},
        ["redistribute table 10 metric 6"],
        "redistribute-table[table-id='10']",
    ),
]

# the aggregates of the instances and the networks they cover
BASE_AGGREGATE = "10.80.0.0/16"
BASE_NETWORK = "10.80.1.0/24"
RED_AGGREGATE = "10.81.0.0/16"
RED_NETWORK = "10.81.1.0/24"
RED_AGGREGATE6 = "2001:db8:81::/48"
RED_NETWORK6 = "2001:db8:81:1::/64"
BLUE_AGGREGATE = "10.82.0.0/16"
BLUE_NETWORK = "10.82.1.0/24"
AGGREGATES = [BASE_AGGREGATE, RED_AGGREGATE, BLUE_AGGREGATE]
TENANT_PREFIXES = [RED_AGGREGATE, RED_NETWORK, BLUE_AGGREGATE, BLUE_NETWORK]

# RED's distance: every kind of route the same, whatever kind bgpd gives
# its own aggregate
DISTANCE = 150


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def test_the_instances_run(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    up(tgen)


@pytest.mark.parametrize(
    "family,header,begin,first,first_lines,then,then_lines,node",
    [case[1:] for case in SCALARS],
    ids=[case[0] for case in SCALARS],
)
def test_a_family_setting_of_the_tenant(
    tgen, family, header, begin, first, first_lines, then, then_lines, node
):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    before = blocks(r1)
    wait_for(lines_are(r1, RED, header, begin, []), "set before the commit")
    commit_tenant(r1, "RED", {family: first})
    wait_for(lines_are(r1, RED, header, begin, first_lines), "written")
    commit_tenant(r1, "RED", {family: then})
    wait_for(lines_are(r1, RED, header, begin, then_lines), "written again")
    remove_tenant(r1, "RED", "%s/%s" % (family, node))
    wait_for(lines_are(r1, RED, header, begin, []), "removed")
    after = blocks(r1)
    for key in (BASE, BLUE):
        assert after.get(key) == before.get(key), "RED's commits changed %s" % (
            key or "the base instance"
        )


def network_aggregate(network, aggregate):
    "The data of a family with network and the aggregate that covers it."
    return {"network": [{"prefix": network}], "aggregate": [{"prefix": aggregate}]}


def test_aggregates_in_the_vrf_of_their_instance(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    edit_ok(
        r1,
        "merge",
        BGP,
        {
            "frr-bgp:bgp": {
                "address-family": {
                    "ipv4-unicast": network_aggregate(BASE_NETWORK, BASE_AGGREGATE)
                }
            }
        },
    )
    commit_tenant(
        r1,
        "RED",
        {
            "ipv4-unicast": network_aggregate(RED_NETWORK, RED_AGGREGATE),
            "ipv6-unicast": network_aggregate(RED_NETWORK6, RED_AGGREGATE6),
        },
    )
    commit_tenant(
        r1, "BLUE", {"ipv4-unicast": network_aggregate(BLUE_NETWORK, BLUE_AGGREGATE)}
    )
    wait_for(
        bgp_has(r1, "red", {RED_NETWORK: [0], RED_AGGREGATE: [0], BLUE_NETWORK: None}),
        "RED's BGP table",
    )
    wait_for(
        bgp_has(r1, "red", {RED_NETWORK6: [0], RED_AGGREGATE6: [0]}, "ipv6"),
        "RED's IPv6 table",
    )

    def base_in_zebra():
        if not isinstance(zebra_distance(r1, None, BASE_AGGREGATE), int):
            return "the base instance's aggregate is not in zebra"
        return None

    wait_for(base_in_zebra, "the base instance's aggregate")
    # a tenant's own aggregate has the distance the base instance's has
    base = zebra_distance(r1, None, BASE_AGGREGATE)
    assert isinstance(base, int), base
    wait_for(
        zebra_has(
            r1,
            "red",
            {RED_AGGREGATE: base, BASE_AGGREGATE: None, BLUE_AGGREGATE: None},
        ),
        "RED's aggregate in zebra",
    )
    wait_for(
        zebra_has(r1, "red", {RED_AGGREGATE6: base}), "RED's IPv6 aggregate in zebra"
    )
    wait_for(
        zebra_has(
            r1,
            "blue",
            {BLUE_AGGREGATE: base, RED_AGGREGATE: None, BASE_AGGREGATE: None},
        ),
        "BLUE's aggregate in zebra",
    )
    wait_for(
        zebra_has(r1, None, {RED_AGGREGATE: None, BLUE_AGGREGATE: None}),
        "a tenant's aggregate in the default VRF",
    )
    wait_for(
        bgp_has(
            r2,
            None,
            dict({prefix: None for prefix in TENANT_PREFIXES}, **{BASE_AGGREGATE: [0]}),
        ),
        "r2 has a tenant's route or not the base instance's aggregate",
    )


def test_the_distance_of_a_tenant_in_zebra(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    before = {
        prefix: zebra_distance(r1, vrf, prefix)
        for vrf, prefix in ((None, BASE_AGGREGATE), ("blue", BLUE_AGGREGATE))
    }
    assert all(isinstance(value, int) for value in before.values()), before
    red = zebra_distance(r1, "red", RED_AGGREGATE)
    assert isinstance(red, int) and DISTANCE != red, red
    distance = {"external": DISTANCE, "internal": DISTANCE, "local": DISTANCE}
    commit_tenant(r1, "RED", {"ipv4-unicast": {"distance": distance}})
    wait_for(zebra_has(r1, "red", {RED_AGGREGATE: DISTANCE}), "RED's distance")
    wait_for(zebra_has(r1, None, {BASE_AGGREGATE: before[BASE_AGGREGATE]}), "base")
    wait_for(zebra_has(r1, "blue", {BLUE_AGGREGATE: before[BLUE_AGGREGATE]}), "BLUE")
    remove_tenant(r1, "RED", "ipv4-unicast/distance")
    wait_for(zebra_has(r1, "red", {RED_AGGREGATE: red}), "RED's distance removed")


def test_a_network_removed_takes_its_aggregate(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    remove_tenant(r1, "BLUE", "ipv4-unicast/network[prefix='%s']" % BLUE_NETWORK)
    wait_for(
        bgp_has(r1, "blue", {BLUE_NETWORK: None, BLUE_AGGREGATE: None}),
        "BLUE's aggregate without a route",
    )
    wait_for(zebra_has(r1, "blue", {BLUE_AGGREGATE: None}), "BLUE's aggregate in zebra")
    wait_for(bgp_has(r1, "red", {RED_AGGREGATE: [0]}), "RED lost its aggregate")
    commit_tenant(r1, "BLUE", {"ipv4-unicast": {"network": [{"prefix": BLUE_NETWORK}]}})
    wait_for(bgp_has(r1, "blue", {BLUE_AGGREGATE: [0]}), "BLUE's aggregate back")


def test_the_same_tree_after_a_cold_start(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit_tenant(
        r1,
        "RED",
        {
            "ipv4-unicast": {
                "distance": {
                    "external": DISTANCE,
                    "internal": DISTANCE,
                    "local": DISTANCE,
                },
                "maximum-paths": {"ebgp": 2},
            },
            "ipv4-multicast": {"dampening": DAMP},
        },
    )
    wait_for(zebra_has(r1, "red", {RED_AGGREGATE: DISTANCE}), "RED's distance")

    def observe():
        return {
            "zebra": {
                vrf: {prefix: zebra_distance(r1, vrf, prefix) for prefix in AGGREGATES}
                for vrf in (None, "red", "blue")
            },
            "red": bgp_routes(r1, "red"),
            "red6": bgp_routes(r1, "red", "ipv6"),
            "blue": bgp_routes(r1, "blue"),
            "lines": [
                family_lines(r1, key, header)
                for key in (RED, BLUE)
                for header in (V4, V4M, V6)
            ],
            "r2": bgp_routes(r2, None, among=TENANT_PREFIXES),
        }

    got = observe()
    assert got["r2"] == {}, got
    assert got["zebra"]["red"][RED_AGGREGATE] == DISTANCE, got
    same_tree(tgen, observe, "the families of the tenants", NAMES, topology=TOPOLOGY)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
