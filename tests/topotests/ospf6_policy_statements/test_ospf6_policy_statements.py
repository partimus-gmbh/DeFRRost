#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
ospf6d asks the policies and the prefix lists of /policy that its lines name.

r1 redistributes static routes by STATIC, originates a default route by
DEFAULT, which is asked about that route itself, and passes from area 1 the
prefixes of AREA-OUT. r3 advertises the addresses of lo that are in ADVERTISE.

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

pytestmark = [pytest.mark.ospf6d, pytest.mark.mgmtd]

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


ONE, TWO, THREE = "2001:db8:1::", "2001:db8:2::", "2001:db8:3::"
FORWARD = "2001:db8:100::99"
# type, metric, tag and forwarding address of an external route
STATICS = {ONE: (1, 0, 7, FORWARD), TWO: (2, 30, None, None)}
DEFAULTS = {"::": (1, 4, 3, None)}
EXTERNALS = {**STATICS, **DEFAULTS}
LO_30, LO_31, LO_32 = ("2001:db8:%s::1/128" % n for n in (30, 31, 32))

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
                "forwarding-address": FORWARD,
            },
        },
        {"name": "two", "from": {"prefix-list": "TWO"}, "action": {"type": "accept"}},
    ],
}
DEFAULT = {
    "name": "DEFAULT",
    "entry": [
        {
            "name": "all",
            "action": {
                "type": "accept",
                "metric": {"set": 4},
                "metric-type": "type-1",
                "tag": 3,
            },
        }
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
    out = router.vtysh_cmd(
        "show ipv6 ospf6 database as-external detail json", isjson=True
    )
    if "asScopedLinkStateDb" not in out:
        return "%s: no database in %s" % (router.name, out)
    got = {
        lsa["prefix"].split("/")[0]: (
            2 if "E" in lsa["bits"] else 1,
            lsa["metric"],
            lsa.get("tag"),
            lsa.get("forwardingAddress"),
        )
        for scope in out["asScopedLinkStateDb"]
        for lsa in scope.get("lsa", [])
        if lsa["advertisingRouter"] == "1.1.1.1" and lsa["age"] < 3600
    }
    return None if got == expected else "%s has %s" % (router.name, got)


@retry(retry_timeout=60, retry_sleep=0.5)
def wait_routes(router, kind, present, absent):
    "router has a route of path type kind to each of present and none to absent."
    out = router.vtysh_cmd("show ipv6 ospf6 route json", isjson=True)
    if "routes" not in out:
        return "%s: no routes in %s" % (router.name, out)
    got = {p: held[0]["pathType"] for p, held in out["routes"].items() if held}
    wrong = [p for p in present if got.get(p) != kind]
    there = [p for p in absent if p in got]
    if wrong or there:
        return "%s: missing %s, unwanted %s in %s" % (router.name, wrong, there, got)
    return None


def test_converged(tgen):
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    assert wait_externals(r2, EXTERNALS) is None
    assert wait_routes(r1, "IA", [LO_30, LO_31], [LO_32]) is None
    assert wait_routes(r2, "IE", [LO_30], [LO_31, LO_32]) is None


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
    assert wait_externals(r2, {**EXTERNALS, ONE: (2, 5, 8, None)}) is None

    data = {"frr-policy:entry": [dict(STATIC["entry"][0], action={"type": "accept"})]}
    native_edit_ok(r1, "replace", entry("STATIC", "one"), data)
    assert wait_externals(r2, {**EXTERNALS, ONE: (2, 30, None, None)}) is None

    policy(r1, prefix_list=[prefixes("TWO", ("2001:db8::/32", "longer"))])
    more = {**EXTERNALS, ONE: (2, 30, None, None), THREE: (2, 30, None, None)}
    assert wait_externals(r2, more) is None

    replaced(r1, "TWO")
    without = {ONE: (2, 30, None, None), **DEFAULTS}
    assert wait_externals(r2, without) is None, "an empty prefix list takes nothing"

    replaced(r1, "TWO", ("2001:db8:2::/64", "exact"))
    policy(r1, policy_statement=[STATIC])
    assert wait_externals(r2, EXTERNALS) is None


def test_policy_goes_and_comes(tgen):
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    native_edit_ok(r1, "remove", statement("STATIC"))
    assert wait_externals(r2, DEFAULTS) is None
    policy(r1, policy_statement=[STATIC])
    assert wait_externals(r2, EXTERNALS) is None


def test_default_route(tgen):
    """The default route follows DEFAULT: other values, one that rejects it, one
    that nothing defines."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    data = {"frr-policy:entry": [{"name": "all", "action": {"type": "accept"}}]}
    native_edit_ok(r1, "replace", entry("DEFAULT", "all"), data)
    assert wait_externals(r2, {**STATICS, "::": (2, 9, None, None)}) is None
    data = {"frr-policy:entry": [{"name": "all", "action": {"type": "reject"}}]}
    native_edit_ok(r1, "replace", entry("DEFAULT", "all"), data)
    assert wait_externals(r2, STATICS) is None
    native_edit_ok(
        r1, "replace", entry("DEFAULT", "all"), {"frr-policy:entry": DEFAULT["entry"]}
    )
    assert wait_externals(r2, EXTERNALS) is None
    native_edit_ok(r1, "remove", statement("DEFAULT"))
    assert wait_externals(r2, STATICS) is None
    policy(r1, policy_statement=[DEFAULT])
    assert wait_externals(r2, EXTERNALS) is None


def test_area_list(tgen):
    "An empty list takes nothing, and so does one that nothing defines."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    policy(r1, prefix_list=[prefixes("AREA-OUT", ("2001:db8:31::/64", "orlonger"))])
    assert wait_routes(r2, "IE", [LO_30, LO_31], [LO_32]) is None
    replaced(r1, "AREA-OUT")
    assert wait_routes(r2, "IE", [], [LO_30, LO_31]) is None
    replaced(r1, "AREA-OUT", ("2001:db8:30::/64", "orlonger"))
    assert wait_routes(r2, "IE", [LO_30], [LO_31]) is None
    native_edit_ok(r1, "remove", prefix_list("AREA-OUT"))
    assert wait_routes(r2, "IE", [], [LO_30, LO_31]) is None
    policy(r1, prefix_list=[prefixes("AREA-OUT", ("2001:db8:30::/64", "orlonger"))])
    assert wait_routes(r2, "IE", [LO_30], [LO_31]) is None


def test_advertise_list(tgen):
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    replaced(r3, "ADVERTISE", ("2001:db8:32::/64", "orlonger"))
    assert wait_routes(r1, "IA", [LO_32], [LO_30, LO_31]) is None
    replaced(r3, "ADVERTISE")
    assert wait_routes(r1, "IA", [], [LO_30, LO_31, LO_32]) is None
    native_edit_ok(r3, "remove", prefix_list("ADVERTISE"))
    both = [("2001:db8:30::/64", "orlonger"), ("2001:db8:31::/64", "orlonger")]
    policy(r3, prefix_list=[prefixes("ADVERTISE", *both)])
    assert wait_routes(r1, "IA", [LO_30, LO_31], [LO_32]) is None


def test_refused(tgen):
    """ospf6d refuses a policy that one of its lines can not apply, and a line
    that names one. A policy that nobody names is not refused."""
    r1 = tgen.gears["r1"]
    igp = {"type": "accept", "metric": {"set": "igp"}}
    for name, held, line in (
        ("STATIC", "one", "redistribute static"),
        ("DEFAULT", "all", "default-information originate"),
    ):
        native_edit_refused(
            r1,
            "replace",
            entry(name, held),
            {"frr-policy:entry": [{"name": held, "action": igp}]},
            'router ospf6, %s route-map "%s", entry "%s"' % (line, name, held),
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
            ("(config)", "router ospf6"),
            ("(config-ospf6)", "redistribute connected route-map BGP"),
        ],
        '% router ospf6, redistribute connected route-map "BGP", entry "ten": '
        "igp, aigp and round-trip-time are metrics of BGP. Give a number.",
    )
    native_edit_ok(r1, "remove", statement("BGP"))
    assert wait_externals(tgen.gears["r2"], EXTERNALS) is None


def test_line_names_another_policy(tgen):
    "A line without a policy, and one with a policy that comes later."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    line = "configure terminal\nrouter ospf6\n redistribute static metric 30"
    config(r1, line + "\n")
    every = {held: (2, 30, None, None) for held in (ONE, TWO, THREE)}
    assert wait_externals(r2, {**every, **DEFAULTS}) is None
    config(r1, line + " route-map LATER\n")
    assert wait_externals(r2, DEFAULTS) is None
    policy(r1, policy_statement=[dict(STATIC, name="LATER")])
    assert wait_externals(r2, EXTERNALS) is None
    config(r1, line + " route-map STATIC\n")
    native_edit_ok(r1, "remove", statement("LATER"))
    assert wait_externals(r2, EXTERNALS) is None


def test_ospf6d_restarted_alone(tgen):
    "ospf6d gets the policies again, with its lines of frr.conf."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r1.net.killRouterDaemons(["ospf6d"])
    error = r1.net.startRouterDaemons(["ospf6d"], replay_config=True)
    assert error == "", "starting ospf6d: %s" % error
    config_loads_ok(r1)
    assert wait_externals(r2, EXTERNALS) is None
    assert wait_routes(r2, "IE", [LO_30], [LO_31]) is None


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
