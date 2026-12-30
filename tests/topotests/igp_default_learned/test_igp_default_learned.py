#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
"default-information originate" without always, and a default route that the
protocol itself brought into the table.

r1 and r2 announce the default route of their table. The one that r3 announces
gets into both tables by ospfd, ospf6d or isisd: neither may announce it as its
own, or each keeps that of the other when r3 no longer has one.

    r1 --- s1 --- r2
           |
           r3
"""

import functools
import time

import pytest
from lib import static_model
from lib.mgmt_edit import config
from lib.topogen import Topogen
from lib.topotest import expect_within

pytestmark = [
    pytest.mark.ospfd,
    pytest.mark.ospf6d,
    pytest.mark.isisd,
    pytest.mark.mgmtd,
]

LIMIT = 40
MAX_AGE = 3600

DEFAULT = {"ipv4": "0.0.0.0/0", "ipv6": "::/0"}
GATEWAY = {"ipv4": "192.168.0.9", "ipv6": "2001:db8:100::9"}
IP = {"ipv4": "ip", "ipv6": "ipv6"}
FAMILY = {"ospf": "ipv4", "ospf6": "ipv6", "isis-ipv4": "ipv4", "isis-ipv6": "ipv6"}
NAMES = ("r1", "r2", "r3")


def ospf_defaults(router):
    "Who announces a default route, with which tag and forwarding address."
    out = router.vtysh_cmd("show ip ospf database detail json", isjson=True)
    for lsa in out.get("asExternalLinkStates", []):
        if lsa["lsaAge"] < MAX_AGE and lsa["linkStateId"] == "0.0.0.0":
            forward = lsa["forwardAddress"]
            yield (
                "r" + lsa["advertisingRouter"][-1],
                lsa["externalRouteTag"],
                None if forward == "0.0.0.0" else forward,
            )


def ospf6_defaults(router):
    out = router.vtysh_cmd(
        "show ipv6 ospf6 database as-external detail json", isjson=True
    )
    for scope in out["asScopedLinkStateDb"]:
        for lsa in scope.get("lsa", []):
            # a length of 0 is not shown
            if lsa["age"] < MAX_AGE and lsa["prefix"].split("/")[0] == "::":
                yield (
                    "r" + lsa["advertisingRouter"][-1],
                    lsa.get("tag", 0),
                    lsa.get("forwardingAddress"),
                )


OSPF = {"ospf": ospf_defaults, "ospf6": ospf6_defaults}


def isis_announcers(router, af):
    out = router.vtysh_cmd("show isis database detail json", isjson=True)
    for area in out["areas"]:
        for level in area["levels"]:
            for lsp in level.get("lsps", []):
                if af == "ipv4":
                    found = [reach["ipReach"] for reach in lsp.get("extIpReach", [])]
                else:
                    found = [reach["prefix"] for reach in lsp.get("ipv6Reach", [])]
                if DEFAULT[af] in found:
                    # the name of the router, then the pseudonode and the fragment
                    yield lsp["lsp"]["id"].split(".")[0]


def announcers(router, proto):
    "Who announces a default route, by what router was sent."
    if proto.startswith("isis"):
        return sorted(isis_announcers(router, FAMILY[proto]))
    return sorted(name for name, _, _ in OSPF[proto](router))


def announced_by_r1(router, proto):
    "The tag and the forwarding address of the default route of r1."
    return [found[1:] for found in OSPF[proto](router) if found[0] == "r1"]


def table(router, proto):
    "The protocols that gave the table of router a default route."
    default = DEFAULT[FAMILY[proto]]
    show = "show %s route %s json" % (IP[FAMILY[proto]], default)
    out = router.vtysh_cmd(show, isjson=True)
    return sorted(entry["protocol"] for entry in out.get(default, []))


def wait_announcers(tgen, proto, names):
    for name in NAMES:
        expect_within(
            functools.partial(announcers, tgen.gears[name], proto),
            names,
            LIMIT,
            desc="who announces the default route of %s, on %s" % (proto, name),
        )


def stay_announcers(tgen, proto, names, seconds=6):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        found = announcers(tgen.gears["r3"], proto)
        assert found == names, "%s announce the default route of %s" % (found, proto)


def wait_table(router, proto, protocols):
    expect_within(
        functools.partial(table, router, proto),
        protocols,
        LIMIT,
        desc="default route of %s in the table of %s" % (proto, router.name),
    )


def originate(router, proto, words):
    "Set the default-information line of router, None for no line."
    line = "default-information originate"
    if proto.startswith("isis"):
        block = "router isis 1"
        line += " %s level-2" % FAMILY[proto]
    else:
        block = "router " + proto
    line = "no " + line if words is None else (line + " " + words).rstrip()
    config(router, "configure terminal\n%s\n %s\n" % (block, line))


def static_line(proto, tag=0):
    af = FAMILY[proto]
    line = "%s route %s %s" % (IP[af], DEFAULT[af], GATEWAY[af])
    return line + (" tag %d" % tag if tag else "")


def static_gone(router, proto, tag=0):
    "Take the static default route away if router has it."
    if static_model.route_entry(static_model.running(router), DEFAULT[FAMILY[proto]]):
        static_model.lines_ok(router, ["no " + static_line(proto, tag)])


def own(proto):
    "How zebra names the protocol."
    return proto.split("-")[0]


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1", "r2", "r3")}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(name="learned", params=list(FAMILY))
def fixture_learned(tgen, request):
    "r3 announces a default route that r1 and r2 have from it alone."
    proto = request.param
    wait_announcers(tgen, proto, [])
    originate(tgen.gears["r3"], proto, "always")
    for name in ("r1", "r2"):
        wait_table(tgen.gears[name], proto, [own(proto)])
    yield proto
    static_gone(tgen.gears["r1"], proto)
    static_gone(tgen.gears["r3"], proto, 77)
    for name in NAMES:
        originate(tgen.gears[name], proto, None)
    wait_announcers(tgen, proto, [])


def test_learned_is_not_announced(tgen, learned):
    "Only r3 has a default route of its own, only r3 announces one."
    for name in ("r1", "r2"):
        originate(tgen.gears[name], learned, "")
    stay_announcers(tgen, learned, ["r3"])


def test_goes_with_the_one_that_had_it(tgen, learned):
    "r3 has no default route any more: nobody has."
    for name in ("r1", "r2"):
        originate(tgen.gears[name], learned, "")
    originate(tgen.gears["r3"], learned, None)
    wait_announcers(tgen, learned, [])
    for name in ("r1", "r2"):
        wait_table(tgen.gears[name], learned, [])


def test_static_beside_the_learned_one(tgen, learned):
    "The static default route of r1 is announced while it is there."
    r1 = tgen.gears["r1"]
    originate(r1, learned, "")
    static_model.lines_ok(r1, [static_line(learned)])
    wait_table(r1, learned, sorted([own(learned), "static"]))
    wait_announcers(tgen, learned, ["r1", "r3"])
    static_model.lines_ok(r1, ["no " + static_line(learned)])
    wait_table(r1, learned, [own(learned)])
    wait_announcers(tgen, learned, ["r3"])
    stay_announcers(tgen, learned, ["r3"])


@pytest.mark.parametrize("learned", list(OSPF), indirect=True)
def test_always_has_its_own_values(tgen, learned):
    """r1 has a default route from r3 with a tag and a gateway, and changes to
    always: it announces one of its own, with nothing of that of r3."""
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    static_model.lines_ok(r3, [static_line(learned, 77)])
    # always does not take the values of the table in ospf6d
    originate(r3, learned, "")
    expect_within(
        lambda: [found[:2] for found in OSPF[learned](r1)],
        [("r3", 77)],
        LIMIT,
        desc="default route of r3 with its tag",
    )
    originate(r1, learned, "")
    originate(r1, learned, "always")
    wait_announcers(tgen, learned, ["r1", "r3"])
    for name in ("r1", "r2"):
        expect_within(
            functools.partial(announced_by_r1, tgen.gears[name], learned),
            [(0, None)],
            LIMIT,
            desc="default route of r1, on " + name,
        )
    end = time.monotonic() + 6
    while time.monotonic() < end:
        assert announced_by_r1(r3, learned) == [(0, None)]
    originate(r3, learned, None)
    static_gone(r3, learned, 77)
    wait_announcers(tgen, learned, ["r1"])
    assert announced_by_r1(r3, learned) == [(0, None)]


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
