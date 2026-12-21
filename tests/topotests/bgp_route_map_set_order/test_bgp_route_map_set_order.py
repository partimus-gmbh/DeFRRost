#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The set actions of one route-map entry run in one order: those that clear
an attribute, then those that replace it, then those that add to it. The
order in which they were configured decides nothing, so a route comes out
alike after the load of the configuration, after an edit of any of the
set actions and after a restart of bgpd.

r1 sends two routes with an AS path, communities, large and extended
communities. r2 applies one import map to them: entry 10 has a clear, a
replace and an add on each of these attributes (as far as the attribute
has the clause), where every clear also names a value that the replace or
the add puts in, and the AS path's add an AS number the clear excludes.
Entry 20 has the two clauses that replace the communities, the second with
"additive".

A third route comes without extended communities. Entry 12 sets a route
target and a site of origin whose types sort the other way round than the
two clauses run, and goes on to entry 14, which denies a route that has both.
"""

import json
import os

import pytest
from lib import topotest
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

BGP = "frr-bgp-route-map:"
METRIC = "frr-route-map:set-metric"
RMAP_IN = "/frr-route-map:lib/route-map[name='RM_IN']"

# the sequence of the entry: the route it matches and what it makes of it
ROUTES = {
    10: (
        "10.1.0.0/24",
        {
            "as-path": ["65030", "65010", "65020", "65020"],
            "communities": {"65002:20", "65002:30", "65002:99"},
            "large communities": {"65002:0:20", "65002:0:99"},
            "extended communities": {"RT:65002:1", "SoO:65002:2", "Color:01:100"},
        },
    ),
    20: (
        "10.2.0.0/24",
        {
            "as-path": ["65001", "65010", "65001"],
            "communities": {"65002:40", "65002:50"},
            "large communities": {"65001:0:1", "65001:0:2"},
            "extended communities": {"RT:65001:1", "SoO:65001:2"},
        },
    ),
}

# the entry, the set action, its leaf, its value in frr.conf, another value
CLAUSES = [
    (10, "as-path-exclude", "exclude-as-path", "65010", "65011"),
    (10, "as-path-replace", "replace-as-path", "any 65020", "any 65021"),
    (10, "as-path-prepend", "prepend-as-path", "65030 65010", "65031"),
    (10, "comm-list-delete", "comm-list-name-delete", "DEL", "NONE"),
    (10, "set-community", "community-string", "65002:20 65002:99", "65002:21"),
    (10, "comm-list-add", "comm-list-name-add", "ADD", "OTHER"),
    (10, "large-comm-list-delete", "comm-list-name", "DEL", "NONE"),
    (
        10,
        "set-large-community",
        "large-community-string",
        "65002:0:20 65002:0:99",
        "65002:0:21",
    ),
    (10, "set-extcommunity-none", "extcommunity-none", True, None),
    (10, "extended-comm-list-delete", "comm-list-name", "DEL", "NONE"),
    (10, "set-extcommunity-rt", "extcommunity-rt", "65002:1", "65002:7"),
    (10, "set-extcommunity-soo", "extcommunity-soo", "65002:2", "65002:8"),
    (10, "set-extcommunity-color", "extcommunity-color", "01:100", "01:101"),
    (20, "comm-list-replace", "comm-list-name-replace", "REPLACE", "OTHER"),
    (20, "set-community", "community-string", "65002:50 additive", "65002:51"),
]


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


@pytest.fixture(scope="module")
def metrics():
    """The metrics the edits set, each once: the route that has the metric
    of an edit was made by the map as that edit left it."""
    return iter(range(101, 1000))


def received(router, prefix):
    "The metric and the attributes of r2's path to prefix, None without one."
    out = json.loads(router.vtysh_cmd("show bgp ipv4 unicast %s json" % prefix))
    if not out.get("paths"):
        return None
    path = out["paths"][0]

    def words(key):
        return set(path.get(key, {}).get("string", "").split())

    return path.get("metric"), {
        "as-path": path["aspath"]["string"].split(),
        "communities": words("community"),
        "large communities": words("largeCommunity"),
        "extended communities": words("extendedCommunity"),
    }


def expect_route(router, sequence, metric, count=30):
    """r2's route of the entry has the metric, so the map as it is now made
    it, and with it the attributes of ROUTES."""
    prefix, attributes = ROUTES[sequence]

    def made():
        route = received(router, prefix)
        return route[1] if route and route[0] == metric else None

    _, got = topotest.run_and_expect(made, attributes, count=count, wait=1)
    assert got == attributes, "%s with metric %s" % (prefix, metric)


def action(sequence, identity):
    return "%s/entry[sequence='%d']/set-action[action='%s']" % (
        RMAP_IN,
        sequence,
        identity,
    )


def clause(sequence, *leaves):
    "The merge of an entry's set actions, leaves as (identity, leaf, value)."
    return (
        "merge",
        "/frr-route-map:lib",
        {
            "frr-route-map:lib": {
                "route-map": [
                    {
                        "name": "RM_IN",
                        "entry": [
                            {
                                "sequence": sequence,
                                "set-action": [
                                    {
                                        "action": identity,
                                        "rmap-set-action": {leaf: value},
                                    }
                                    for identity, leaf, value in leaves
                                ],
                            }
                        ],
                    }
                ]
            }
        },
    )


@pytest.mark.parametrize("sequence", sorted(ROUTES))
def test_order_after_load(tgen, sequence):
    expect_route(tgen.gears["r2"], sequence, 100, count=90)


@pytest.mark.parametrize(
    "sequence,identity,leaf,value,other",
    [case for case in CLAUSES if case[4] is not None],
    ids=lambda v: str(v).replace(" ", "_"),
)
def test_order_after_edit(tgen, metrics, sequence, identity, leaf, value, other):
    "Another value and the first one again: the route is the same."
    r2 = tgen.gears["r2"]
    metric = next(metrics)

    edit_ok(r2, *clause(sequence, (BGP + identity, BGP + leaf, other)))
    edit_ok(
        r2,
        *clause(
            sequence, (BGP + identity, BGP + leaf, value), (METRIC, "value", metric)
        ),
    )
    expect_route(r2, sequence, metric)


@pytest.mark.parametrize(
    "sequence,identity,leaf,value",
    [case[:4] for case in CLAUSES],
    ids=lambda v: str(v).replace(" ", "_"),
)
def test_order_after_removal(tgen, metrics, sequence, identity, leaf, value):
    "Removed and configured again: the route is the same."
    r2 = tgen.gears["r2"]
    metric = next(metrics)

    edit_ok(r2, "delete", action(sequence, BGP + identity))
    edit_ok(
        r2,
        *clause(
            sequence, (BGP + identity, BGP + leaf, value), (METRIC, "value", metric)
        ),
    )
    expect_route(r2, sequence, metric)


def test_match_after_sets(tgen):
    """A list with the two extended communities an earlier entry set matches
    the route, so r2 has the other two routes and not the third."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    sent = "show bgp ipv4 unicast neighbors 192.168.1.2 advertised-routes json"
    everything = {"10.1.0.0/24", "10.2.0.0/24", "10.3.0.0/24"}

    def advertised():
        return set(json.loads(r1.vtysh_cmd(sent)).get("advertisedRoutes", {}))

    _, got = topotest.run_and_expect(advertised, everything, count=30, wait=1)
    assert got == everything, "the routes r1 sends"

    def table():
        routes = json.loads(r2.vtysh_cmd("show bgp ipv4 unicast json"))["routes"]
        made = {prefix: received(r2, prefix) for prefix in routes}
        return {
            prefix: route[1]["extended communities"]
            for prefix, route in made.items()
            if route
        }

    expected = {
        prefix: attributes["extended communities"]
        for prefix, attributes in ROUTES.values()
    }
    _, got = topotest.run_and_expect(table, expected, count=30, wait=1)
    assert got == expected, "the routes r2 accepts, with their extended communities"


def test_order_after_restart(tgen):
    """A new bgpd gets the whole map at once. startDaemons() loads frr.conf
    into mgmtd again, so the metric is the file's."""
    r2 = tgen.gears["r2"]

    r2.killDaemons(["bgpd"])
    r2.startDaemons(["bgpd"])
    for sequence in ROUTES:
        expect_route(r2, sequence, 100, count=90)


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
