#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
"default-information originate always" of ospfd and ospf6d.

r1 announces a default route whether its table has one or not. The one of the
table comes from the redistributed static routes and brings its values (tag,
forwarding address). When it goes, the default route stays announced, with the
values of the setting alone. r2 observes.

    r1 --- s1 --- r2
          area 0
"""

import functools
import time

import pytest
from lib import policy_model, static_model
from lib.mgmt_edit import config, config_loads_ok, native_edit_ok, native_edit_result
from lib.topogen import Topogen
from lib.topotest import expect_within

pytestmark = [pytest.mark.ospfd, pytest.mark.ospf6d, pytest.mark.mgmtd]

LIMIT = 40
MAX_AGE = 3600

DEFAULT = {"ipv4": "0.0.0.0/0", "ipv6": "::/0"}
MARKER = {"ipv4": "198.51.100.0/24", "ipv6": "2001:db8:51::/64"}
GATEWAY = {"ipv4": "192.168.0.3", "ipv6": "2001:db8:100::3"}
ROUTER = {"ipv4": "router ospf", "ipv6": "router ospf6"}
IP = {"ipv4": "ip", "ipv6": "ipv6"}

both = pytest.mark.parametrize("af", ["ipv4", "ipv6"])


def own(metric=1, kind=2):
    "What r2 has of a default route that the table of r1 does not hold."
    return {"metric": metric, "type": kind, "tag": 0, "forward": None, "route": True}


def of_table(af, metric=1, kind=2, tag=77):
    "What r2 has of the default route of r1's table."
    return {
        "metric": metric,
        "type": kind,
        "tag": tag,
        "forward": GATEWAY[af],
        "route": True,
    }


def externals(router, af):
    "The external LSAs router holds: prefix to its values, without MaxAge."
    found = {}
    if af == "ipv4":
        out = router.vtysh_cmd("show ip ospf database detail json", isjson=True)
        for lsa in out.get("asExternalLinkStates", []):
            if lsa["lsaAge"] >= MAX_AGE:
                continue
            forward = lsa["forwardAddress"]
            prefix = "%s/%s" % (lsa["linkStateId"], lsa["networkMask"])
            found[prefix] = {
                "metric": lsa["metric"],
                "type": 2 if lsa["metricType"].startswith("E2") else 1,
                "tag": lsa["externalRouteTag"],
                "forward": None if forward == "0.0.0.0" else forward,
            }
        return found
    out = router.vtysh_cmd(
        "show ipv6 ospf6 database as-external detail json", isjson=True
    )
    for scope in out["asScopedLinkStateDb"]:
        for lsa in scope.get("lsa", []):
            if lsa["age"] >= MAX_AGE:
                continue
            # a length of 0 is not shown
            prefix = lsa["prefix"]
            found[prefix if "/" in prefix else prefix + "/0"] = {
                "metric": lsa["metric"],
                "type": 2 if "E" in lsa["bits"] else 1,
                "tag": lsa.get("tag", 0),
                "forward": lsa.get("forwardingAddress"),
            }
    return found


def has_route(router, af):
    "Whether the OSPF process of router uses a default route."
    if af == "ipv4":
        out = router.vtysh_cmd("show ip ospf route json", isjson=True)
        return DEFAULT[af] in out
    out = router.vtysh_cmd("show ipv6 ospf6 route json", isjson=True)
    return DEFAULT[af] in out["routes"]


def seen(router, af):
    "What router has of the default route, None for nothing."
    lsa = externals(router, af).get(DEFAULT[af])
    route = has_route(router, af)
    if lsa is None:
        return "a route without an LSA" if route else None
    return dict(lsa, route=route)


def wait_seen(r2, af, what):
    expect_within(
        functools.partial(seen, r2, af), what, LIMIT, desc="default route of " + af
    )


def stays_seen(r2, af, what, seconds=8):
    "r2 has the default route as what, for that many seconds."
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        assert seen(r2, af) == what, "%s: it did not stay" % af


def wait_marker(r2, af, there):
    expect_within(
        lambda: MARKER[af] in externals(r2, af),
        there,
        LIMIT,
        desc="marker of " + af,
    )


def wait_full(r1, af):
    "The adjacency of r1 is up."

    def full():
        if af == "ipv4":
            out = r1.vtysh_cmd("show ip ospf neighbor json", isjson=True)
            states = [n["nbrState"] for l in out["neighbors"].values() for n in l]
        else:
            out = r1.vtysh_cmd("show ipv6 ospf6 neighbor json", isjson=True)
            states = [n["state"] for n in out["neighbors"]]
        return [state.split("/")[0] for state in states]

    expect_within(full, ["Full"], LIMIT, desc="adjacency of " + af)


def wait_table(r1, af):
    "zebra of r1 has the default route of the table."

    def installed():
        out = r1.vtysh_cmd("show %s route %s json" % (IP[af], DEFAULT[af]), isjson=True)
        return any(route.get("installed") for route in out.get(DEFAULT[af], []))

    expect_within(installed, True, LIMIT, desc="table of r1")


def originate(r1, af, words):
    "Set the default-information line of r1 to words, None for no line."
    if words is None:
        line = "no default-information originate"
    else:
        line = "default-information originate " + words
    config(r1, "configure terminal\n%s\n %s\n" % (ROUTER[af], line))


def redistribute(r1, af, on):
    config(
        r1,
        "configure terminal\n%s\n %sredistribute static\n"
        % (ROUTER[af], "" if on else "no "),
    )


def table_line(af, tag):
    return "%s route %s %s tag %d" % (IP[af], DEFAULT[af], GATEWAY[af], tag)


def table_has(r1, af, tag=77):
    static_model.lines_ok(r1, [table_line(af, tag)])


def table_lost(r1, af, tag=77):
    static_model.lines_ok(r1, ["no " + table_line(af, tag)])


def set_map(r1, *entries):
    native_edit_ok(
        r1,
        "replace",
        policy_model.at_route_map("DEF"),
        {policy_model.RMAP + "route-map": [policy_model.route_map("DEF", *entries)]},
    )


def metric_of(value):
    return policy_model.entry(
        10, "permit", actions=[policy_model.action("set-metric", value)]
    )


def tagged(sequence, verdict):
    return policy_model.entry(
        sequence, verdict, matches=[policy_model.match("match-tag", 77)]
    )


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(name="routers")
def fixture_routers(tgen, af):
    """r1 and r2, r1 with its redistribution, without a default route and
    without the setting, before and after each case."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    wait_marker(r2, af, True)
    wait_seen(r2, af, None)
    yield r1, r2
    originate(r1, af, None)
    redistribute(r1, af, True)
    routes = static_model.running(r1)
    for tag in (77, 88):
        if static_model.route_entry(routes, DEFAULT[af]) and static_model.holds(
            r1, table_line(af, tag)
        ):
            table_lost(r1, af, tag)
    native_edit_result(r1, "remove", policy_model.at_route_map("DEF"))


@both
def test_without_a_route(routers, af):
    "The table has no default route: r2 gets one, and loses it with the line."
    r1, r2 = routers
    originate(r1, af, "always")
    wait_seen(r2, af, own())
    originate(r1, af, None)
    wait_seen(r2, af, None)


@both
def test_route_comes_and_goes(routers, af):
    "Its values are announced while it is there, twice."
    r1, r2 = routers
    originate(r1, af, "always")
    wait_seen(r2, af, own())
    for tag in (77, 88):
        table_has(r1, af, tag)
        wait_seen(r2, af, of_table(af, tag=tag))
        table_lost(r1, af, tag)
        wait_seen(r2, af, own())
    stays_seen(r2, af, own())


@both
def test_metric_and_type(routers, af):
    "The metric and the type of the line, changed while the table has a route."
    r1, r2 = routers
    originate(r1, af, "always metric 30 metric-type 1")
    wait_seen(r2, af, own(30, 1))
    table_has(r1, af)
    wait_seen(r2, af, of_table(af, 30, 1))
    originate(r1, af, "always metric 40 metric-type 2")
    wait_seen(r2, af, of_table(af, 40, 2))
    table_lost(r1, af)
    wait_seen(r2, af, own(40, 2))


@pytest.mark.parametrize("af", ["ipv6"])
def test_route_map_sets_the_metric(routers, af):
    """The route-map of the line, changed with and without a route in the table.
    That of ospfd sets nothing, it only lets the default route pass."""
    r1, r2 = routers
    set_map(r1, metric_of(44))
    originate(r1, af, "always route-map DEF")
    wait_seen(r2, af, own(44))
    set_map(r1, metric_of(45))
    wait_seen(r2, af, own(45))
    table_has(r1, af)
    wait_seen(r2, af, of_table(af, 45))
    set_map(r1, metric_of(46))
    wait_seen(r2, af, of_table(af, 46))
    table_lost(r1, af)
    wait_seen(r2, af, own(46))


@both
def test_route_map_takes_the_route_of_the_table(routers, af):
    "Only the route of the table passes: r2 has a default route while it is there."
    r1, r2 = routers
    set_map(r1, tagged(10, "permit"))
    originate(r1, af, "always route-map DEF")
    stays_seen(r2, af, None)
    table_has(r1, af)
    wait_seen(r2, af, of_table(af))
    table_lost(r1, af)
    wait_seen(r2, af, None)


@both
def test_route_map_refuses_the_route_of_the_table(routers, af):
    """The route of the table is refused, others are not. ospf6d announces the
    one of the setting. ospfd asks about every route that is redistributed, and
    one that passes is enough for the default route that there is."""
    r1, r2 = routers
    set_map(r1, tagged(10, "deny"), policy_model.entry(20, "permit"))
    originate(r1, af, "always route-map DEF")
    wait_seen(r2, af, own())
    table_has(r1, af)
    there = of_table(af) if af == "ipv4" else own()
    wait_seen(r2, af, there)
    stays_seen(r2, af, there)
    table_lost(r1, af)
    wait_seen(r2, af, own())
    stays_seen(r2, af, own())


@both
def test_redistribution_taken_out(routers, af):
    "The redistribution goes, always stays: so does the default route."
    r1, r2 = routers
    originate(r1, af, "always")
    wait_seen(r2, af, own())
    redistribute(r1, af, False)
    wait_marker(r2, af, False)
    stays_seen(r2, af, own())
    redistribute(r1, af, True)
    wait_marker(r2, af, True)
    table_has(r1, af)
    wait_seen(r2, af, of_table(af))
    redistribute(r1, af, False)
    wait_marker(r2, af, False)
    # ospfd asks for the default route of the table with every form of the line
    left = of_table(af) if af == "ipv4" else own()
    wait_seen(r2, af, left)
    stays_seen(r2, af, left)
    table_lost(r1, af)
    wait_seen(r2, af, own())


@both
def test_always_taken_out(routers, af):
    """The line without always: the route of the table is announced as long as
    it is there, with the metric of the line. Then always once more."""
    r1, r2 = routers
    table_has(r1, af)
    originate(r1, af, "always")
    wait_seen(r2, af, of_table(af))
    originate(r1, af, "")
    wait_seen(r2, af, of_table(af, 10))
    originate(r1, af, "always")
    wait_seen(r2, af, of_table(af))
    originate(r1, af, "")
    wait_seen(r2, af, of_table(af, 10))
    table_lost(r1, af)
    wait_seen(r2, af, None)
    originate(r1, af, "always")
    wait_seen(r2, af, own())
    originate(r1, af, "")
    wait_seen(r2, af, None)


@both
def test_process_cleared(routers, af):
    "A process that begins anew announces it again, with the values it had."
    r1, r2 = routers
    clear = {"ipv4": "clear ip ospf process", "ipv6": "clear ipv6 ospf6 process"}[af]
    originate(r1, af, "always")
    wait_seen(r2, af, own())
    r1.vtysh_cmd(clear)
    wait_full(r1, af)
    wait_marker(r2, af, True)
    wait_seen(r2, af, own())
    table_has(r1, af)
    wait_seen(r2, af, of_table(af))
    r1.vtysh_cmd(clear)
    wait_full(r1, af)
    wait_seen(r2, af, of_table(af))
    table_lost(r1, af)
    wait_seen(r2, af, own())


@both
def test_zebra_started_again(routers, af):
    "zebra goes and comes back, the route of the table goes behind that."
    r1, r2 = routers
    originate(r1, af, "always")
    table_has(r1, af)
    wait_seen(r2, af, of_table(af))
    r1.net.killRouterDaemons(["zebra"])
    error = r1.net.startRouterDaemons(["zebra"])
    assert error == "", error
    config_loads_ok(r1)
    wait_table(r1, af)
    # what r2 has can be from before: another tag shows that the daemon hears zebra
    table_has(r1, af, 88)
    wait_seen(r2, af, of_table(af, tag=88))
    table_lost(r1, af, 88)
    wait_seen(r2, af, own())
    stays_seen(r2, af, own())


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
