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

import copy
import json
import os

import pytest
from lib import topotest
from lib.policy_statements import (
    at_statement,
    communities,
    found,
    large_communities,
    running,
)
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

MAP = "RM_IN"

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


def as2(administrator, number):
    "One route target or route origin of a two octet AS."
    return {"as2": [{"global-admin": administrator, "local-admin": number}]}


# the color 01:101 by its octets
COLOR_01_101 = [{"type": "0x03", "sub-type": "0x0b", "value": ["0x400000000065"]}]

# the entry, what it does by the path below action, another value for that
CLAUSES = [
    (10, "as-path/exclude", {"as-number": [65011]}),
    (10, "as-path/replace", {"any": [None], "with": 65021}),
    (10, "as-path/prepend", {"as-number": 65031}),
    (10, "community/set", communities("65002:21")),
    (10, "community/set/list", "OTHER"),
    (10, "large-community/set", large_communities("65002:0:21")),
    (10, "extended-community/remove", None),
    (10, "extended-community/add/route-target", as2(65002, 7)),
    (10, "extended-community/add/route-origin", as2(65002, 8)),
    (10, "extended-community/add/raw", COLOR_01_101),
    (20, "community/set/list", "OTHER"),
    (20, "community/set", communities("65002:51")),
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


def leaf_of(held, name, path):
    "What holds the last node of path below action in the entry name, and that node."
    node = next(e for e in held["entry"] if e["name"] == str(name))["action"]
    *above, last = path.split("/")
    for step in above:
        node = node[step]
    return node, last


def write(router, held):
    "The policy held takes the place of the one that is there."
    edit_ok(
        router, "replace", at_statement(MAP), {"frr-policy:policy-statement": [held]}
    )


def with_metric(held, name, metric):
    "The policy held whose entry name sets metric."
    made = copy.deepcopy(held)
    node, _ = leaf_of(made, name, "metric")
    node["metric"] = {"set": metric}
    return made


@pytest.mark.parametrize("sequence", sorted(ROUTES))
def test_order_after_load(tgen, sequence):
    expect_route(tgen.gears["r2"], sequence, 100, count=90)


@pytest.fixture(scope="module")
def held(tgen):
    "The policy as frr.conf has it."
    return found(running(tgen.gears["r2"]), "policy-statement", MAP)


@pytest.mark.parametrize(
    "name,path,other",
    [case for case in CLAUSES if case[2] is not None],
    ids=lambda v: v if isinstance(v, str) else None,
)
def test_order_after_edit(tgen, metrics, held, name, path, other):
    "Another value and the first one again: the route is the same."
    r2 = tgen.gears["r2"]
    metric = next(metrics)

    changed = copy.deepcopy(held)
    node, last = leaf_of(changed, name, path)
    node[last] = other
    write(r2, changed)
    write(r2, with_metric(held, name, metric))
    expect_route(r2, name, metric)


@pytest.mark.parametrize(
    "name,path",
    [case[:2] for case in CLAUSES],
    ids=lambda v: v if isinstance(v, str) else None,
)
def test_order_after_removal(tgen, metrics, held, name, path):
    "Removed and configured again: the route is the same."
    r2 = tgen.gears["r2"]
    metric = next(metrics)

    changed = copy.deepcopy(held)
    node, last = leaf_of(changed, name, path)
    del node[last]
    write(r2, changed)
    write(r2, with_metric(held, name, metric))
    expect_route(r2, name, metric)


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
