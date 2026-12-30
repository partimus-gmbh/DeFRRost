#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
ospfd asks the policies and the prefix lists of /policy that its lines name.

r1 redistributes static routes by STATIC, originates a default route while
DEFAULT accepts a route that it has, passes between its areas the prefixes
of AREA-OUT and AREA-IN, and takes the neighbors of NEIGHBORS on eth0. r2 is
in area 0 and r3 in area 1, each with two prefixes on lo.

    r2 --- s1 --- r1 --- s2 --- r3
         area 0        area 1
"""

import os

import pytest
from lib.mgmt_edit import (
    config,
    config_loads_ok,
    config_refused,
    native_edit_ok,
    native_edit_refused,
)
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.ospfd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))
POLICY = "/frr-policy:policy"


def statement(name):
    return "%s/policy-statement[name='%s']" % (POLICY, name)


def entry(name, held):
    return "%s/entry[name='%s']" % (statement(name), held)


def prefix_list(name):
    return "%s/prefix-list[name='%s']" % (POLICY, name)


def policy(router, **kinds):
    "Merge the objects of each kind, policy_statement or prefix_list, in one commit."
    held = {kind.replace("_", "-"): objects for kind, objects in kinds.items()}
    native_edit_ok(router, "merge", POLICY, {"frr-policy:policy": held})


def prefixes(name, *entries):
    "A prefix list with entries, (prefix, type) each."
    held = [{"ip-prefix": prefix, "type": kind} for prefix, kind in entries]
    return {"name": name, "prefix": held} if held else {"name": name}


def replaced(router, name, *entries):
    "The prefix list name has entries and nothing else."
    data = {"frr-policy:prefix-list": [prefixes(name, *entries)]}
    native_edit_ok(router, "replace", prefix_list(name), data)


ONE = "10.0.1.0/24"
TWO = "10.0.2.0/24"
DEFAULT_ROUTE = "0.0.0.0/0"
# type, metric and tag of an external route
STATICS = {ONE: ("E1", 0, 7), TWO: ("E2", 30, 0)}
DEFAULTS = {DEFAULT_ROUTE: ("E2", 9, 0)}
EXTERNALS = {**STATICS, **DEFAULTS}
OUT_1, OUT_2 = "10.3.1.1/32", "10.3.2.1/32"
IN_1, IN_2 = "10.2.1.1/32", "10.2.2.1/32"

STATIC = {
    "name": "STATIC",
    "entry": [
        {
            "name": "one",
            "from": {"prefix-list": "ONE"},
            "action": {
                "type": "accept",
                "metric": {"set": 0},
                "metric-type": "type-1",
                "tag": 7,
            },
        },
        {"name": "two", "from": {"prefix-list": "TWO"}, "action": {"type": "accept"}},
    ],
}
DEFAULT = {
    "name": "DEFAULT",
    "entry": [
        {"name": "watch", "from": {"prefix-list": "ONE"}, "action": {"type": "accept"}}
    ],
}


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r1", "r3")}, request.module.__name__)
    tgen.start_topology()
    for name in ("r1", "r2", "r3"):
        tgen.gears[name].load_frr_config(os.path.join(CWD, name, "frr.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@retry(retry_timeout=60, retry_sleep=0.5)
def wait_externals(router, expected):
    "The external routes that router has of r1 are expected and no other."
    out = router.vtysh_cmd("show ip ospf database external json", isjson=True)
    if "routerId" not in out:
        return "%s: no database in %s" % (router.name, out)
    got = {
        "%s/%s"
        % (lsa["linkStateId"], lsa["networkMask"]): (
            lsa["metricType"].split()[0],
            lsa["metric"],
            lsa["externalRouteTag"],
        )
        for lsa in out.get("asExternalLinkStates", [])
        if lsa["advertisingRouter"] == "1.1.1.1" and lsa["lsaAge"] < 3600
    }
    return None if got == expected else "%s has %s" % (router.name, got)


@retry(retry_timeout=60, retry_sleep=0.5)
def wait_inter_area(router, present, absent):
    "router has a route to each prefix of present and to none of absent."
    out = router.vtysh_cmd("show ip ospf route json", isjson=True)
    wrong = [p for p in present if out.get(p, {}).get("routeType") != "N IA"]
    there = [p for p in absent if p in out]
    if wrong or there or not out:
        return "%s: missing %s, unwanted %s in %s" % (router.name, wrong, there, out)
    return None


@retry(retry_timeout=60, retry_sleep=0.5)
def wait_neighbor(router, router_id, full):
    out = router.vtysh_cmd("show ip ospf neighbor json", isjson=True)
    if "neighbors" not in out:
        return "%s: no neighbors in %s" % (router.name, out)
    states = [n["nbrState"] for n in out["neighbors"].get(router_id, [])]
    is_full = any(state.startswith("Full") for state in states)
    return (
        None if is_full == full else "%s: %s is %s" % (router.name, router_id, states)
    )


def test_converged(tgen):
    r2, r3 = tgen.gears["r2"], tgen.gears["r3"]
    assert wait_externals(r2, EXTERNALS) is None
    assert wait_externals(r3, EXTERNALS) is None
    assert wait_inter_area(r2, [OUT_1], [OUT_2]) is None
    assert wait_inter_area(r3, [IN_1], [IN_2]) is None


def test_policy_changes(tgen):
    "Other values, an entry without a change, a list of the policy with one more."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    changed = {
        "type": "accept",
        "metric": {"set": 5},
        "metric-type": "type-2",
        "tag": 8,
    }
    data = {"frr-policy:entry": [dict(STATIC["entry"][0], action=changed)]}
    native_edit_ok(r1, "replace", entry("STATIC", "one"), data)
    assert wait_externals(r2, {**EXTERNALS, ONE: ("E2", 5, 8)}) is None

    data = {"frr-policy:entry": [dict(STATIC["entry"][0], action={"type": "accept"})]}
    native_edit_ok(r1, "replace", entry("STATIC", "one"), data)
    assert wait_externals(r2, {**EXTERNALS, ONE: ("E2", 30, 0)}) is None

    policy(r1, prefix_list=[prefixes("TWO", ("10.0.0.0/16", "longer"))])
    more = {**EXTERNALS, ONE: ("E2", 30, 0), "10.0.3.0/24": ("E2", 30, 0)}
    assert wait_externals(r2, more) is None

    replaced(r1, "TWO")
    without = {ONE: ("E2", 30, 0), **DEFAULTS}
    assert wait_externals(r2, without) is None, "an empty prefix list takes nothing"

    replaced(r1, "TWO", (TWO, "exact"))
    policy(r1, policy_statement=[STATIC])
    assert wait_externals(r2, EXTERNALS) is None


def test_policy_goes_and_comes(tgen):
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    native_edit_ok(r1, "remove", statement("STATIC"))
    assert wait_externals(r2, DEFAULTS) is None
    policy(r1, policy_statement=[STATIC])
    assert wait_externals(r2, EXTERNALS) is None


def test_default_route(tgen):
    """The default route is there while DEFAULT accepts a route: not when its
    condition holds no more, and not when nothing defines DEFAULT."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    data = {
        "frr-policy:entry": [
            {"name": "watch", "from": {"tag": 99}, "action": {"type": "accept"}}
        ]
    }
    native_edit_ok(r1, "replace", entry("DEFAULT", "watch"), data)
    assert wait_externals(r2, STATICS) is None
    data = {"frr-policy:entry": DEFAULT["entry"]}
    native_edit_ok(r1, "replace", entry("DEFAULT", "watch"), data)
    assert wait_externals(r2, EXTERNALS) is None
    native_edit_ok(r1, "remove", statement("DEFAULT"))
    assert wait_externals(r2, STATICS) is None
    policy(r1, policy_statement=[DEFAULT])
    assert wait_externals(r2, EXTERNALS) is None


def test_default_route_of_a_changed_route(tgen):
    """A route that DEFAULT accepts gets a tag that it rejects: the default route
    goes, though no route was withdrawn."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    route = (
        "/frr-vrf:vrf[name='default']/frr-static:static-routes"
        "/route[prefix='10.0.3.0/24']/blackhole/tag"
    )
    data = {
        "frr-policy:entry": [
            {"name": "watch", "from": {"tag": 42}, "action": {"type": "accept"}}
        ]
    }
    native_edit_ok(r1, "replace", entry("DEFAULT", "watch"), data)
    assert wait_externals(r2, STATICS) is None
    for tag, expected in ((42, EXTERNALS), (43, STATICS), (42, EXTERNALS)):
        native_edit_ok(r1, "merge", route, {"frr-static:tag": tag})
        assert wait_externals(r2, expected) is None, "tag %s" % tag
    native_edit_ok(r1, "remove", route)
    assert wait_externals(r2, STATICS) is None
    data = {"frr-policy:entry": DEFAULT["entry"]}
    native_edit_ok(r1, "replace", entry("DEFAULT", "watch"), data)
    assert wait_externals(r2, EXTERNALS) is None


def test_area_lists(tgen):
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    policy(
        r1,
        prefix_list=[
            prefixes("AREA-OUT", ("10.3.2.0/24", "orlonger")),
            prefixes("AREA-IN", ("10.2.2.0/24", "orlonger")),
        ],
    )
    assert wait_inter_area(r2, [OUT_1, OUT_2], []) is None
    assert wait_inter_area(r3, [IN_1, IN_2], []) is None
    replaced(r1, "AREA-OUT")
    assert (
        wait_inter_area(r2, [], [OUT_1, OUT_2]) is None
    ), "an empty list takes nothing"
    assert wait_inter_area(r3, [IN_1, IN_2], []) is None
    native_edit_ok(r1, "remove", prefix_list("AREA-IN"))
    assert wait_inter_area(r3, [], [IN_1, IN_2]) is None
    replaced(r1, "AREA-OUT", ("10.3.1.0/24", "orlonger"))
    policy(r1, prefix_list=[prefixes("AREA-IN", ("10.2.1.0/24", "orlonger"))])
    assert wait_inter_area(r2, [OUT_1], [OUT_2]) is None
    assert wait_inter_area(r3, [IN_1], [IN_2]) is None


def test_neighbor_list(tgen):
    "An empty list has no neighbor, and so has one that nothing defines."
    r1 = tgen.gears["r1"]
    assert wait_neighbor(r1, "2.2.2.2", True) is None
    replaced(r1, "NEIGHBORS")
    assert wait_neighbor(r1, "2.2.2.2", False) is None
    replaced(r1, "NEIGHBORS", ("192.168.1.2/32", "exact"))
    assert wait_neighbor(r1, "2.2.2.2", True) is None
    native_edit_ok(r1, "remove", prefix_list("NEIGHBORS"))
    assert wait_neighbor(r1, "2.2.2.2", False) is None
    assert wait_neighbor(r1, "3.3.3.3", True) is None
    policy(r1, prefix_list=[prefixes("NEIGHBORS", ("192.168.1.0/24", "orlonger"))])
    assert wait_neighbor(r1, "2.2.2.2", True) is None
    assert wait_externals(tgen.gears["r2"], EXTERNALS) is None


def test_refused(tgen):
    """ospfd refuses a policy that one of its lines can not apply, and a line
    that names one. A policy that nobody names is not refused."""
    r1 = tgen.gears["r1"]
    igp = {"type": "accept", "metric": {"set": "igp"}}
    data = {"frr-policy:entry": [dict(STATIC["entry"][0], action=igp)]}
    native_edit_refused(
        r1,
        "replace",
        entry("STATIC", "one"),
        data,
        'router ospf, redistribute static route-map "STATIC", entry "one"',
        [POLICY],
    )
    data = {
        "frr-policy:entry": [
            dict(DEFAULT["entry"][0], action={"type": "accept", "tag": 3})
        ]
    }
    native_edit_refused(
        r1,
        "replace",
        entry("DEFAULT", "watch"),
        data,
        'router ospf, default-information originate route-map "DEFAULT", entry "watch"',
        [POLICY],
    )
    policy(
        r1,
        policy_statement=[{"name": "BGP", "entry": [{"name": "ten", "action": igp}]}],
    )
    config_refused(
        r1,
        [
            ("", "configure terminal"),
            ("(config)", "router ospf"),
            ("(config-router)", "redistribute connected route-map BGP"),
        ],
        '% router ospf, redistribute connected route-map "BGP", entry "ten": '
        "igp, aigp and round-trip-time are metrics of BGP. Give a number.",
    )
    native_edit_ok(r1, "remove", statement("BGP"))
    assert wait_externals(tgen.gears["r2"], EXTERNALS) is None


def test_line_names_another_policy(tgen):
    "A line without a policy, and one with a policy that comes later."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    config(r1, "configure terminal\nrouter ospf\n redistribute static metric 30\n")
    every = {"10.0.%s.0/24" % n: ("E2", 30, 0) for n in (1, 2, 3)}
    assert wait_externals(r2, {**every, **DEFAULTS}) is None
    config(
        r1,
        "configure terminal\nrouter ospf\n redistribute static metric 30 route-map LATER\n",
    )
    assert wait_externals(r2, DEFAULTS) is None
    policy(r1, policy_statement=[dict(STATIC, name="LATER")])
    assert wait_externals(r2, EXTERNALS) is None
    config(
        r1,
        "configure terminal\nrouter ospf\n redistribute static metric 30 route-map STATIC\n",
    )
    native_edit_ok(r1, "remove", statement("LATER"))
    assert wait_externals(r2, EXTERNALS) is None


def test_ospfd_restarted_alone(tgen):
    "ospfd gets the policies again, with its lines of frr.conf."
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    r1.net.killRouterDaemons(["ospfd"])
    error = r1.net.startRouterDaemons(["ospfd"], replay_config=True)
    assert error == "", "starting ospfd: %s" % error
    config_loads_ok(r1)
    assert wait_neighbor(r1, "2.2.2.2", True) is None
    assert wait_externals(r2, EXTERNALS) is None
    assert wait_inter_area(r2, [OUT_1], [OUT_2]) is None
    assert wait_inter_area(r3, [IN_1], [IN_2]) is None


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
