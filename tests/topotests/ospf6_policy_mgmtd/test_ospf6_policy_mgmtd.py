#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
ospf6d gets its route-maps, access-lists and prefix-lists from mgmtd.

r1 (integrated configuration) redistributes static routes through the
route-map RS, which matches the prefix-list PL and sets external type 1,
and is the ABR of area 1, whose prefixes it announces into area 0 through
the export-list EX. r3 keeps its policy in zebra.conf and its OSPFv3
configuration in ospf6d.conf, and advertises the addresses of lo that the
prefix-list AP permits. r2 observes.

    r2 --- s1 --- r1 --- s2 --- r3
         area 0        area 1
"""

import os

import pytest
from lib.mgmt_edit import config, config_loads_ok
from lib.topogen import Topogen, TopoRouter
from munet.testing.util import retry

pytestmark = [pytest.mark.ospf6d, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

A, B, C = "2001:db8:1::/64", "2001:db8:2::/64", "2001:db8:3::/64"
L30, L31 = "2001:db8:30::1/128", "2001:db8:31::1/128"
RS_TEXT = """route-map RS permit 10
 match ipv6 address prefix-list PL
 set metric-type type-1
"""


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r1", "r3")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.gears["r2"].load_frr_config(os.path.join(CWD, "r2/frr.conf"))
    r3 = tgen.gears["r3"]
    r3.load_config(TopoRouter.RD_ZEBRA, os.path.join(CWD, "r3/zebra.conf"))
    r3.load_config(TopoRouter.RD_MGMTD, None)
    r3.load_config(TopoRouter.RD_STATIC, None)
    r3.load_config(TopoRouter.RD_OSPF6, os.path.join(CWD, "r3/ospf6d.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def routes(router):
    """ospf6d's routes of router: prefix to path type. Fails on a show
    without the routes container."""
    out = router.vtysh_cmd("show ipv6 ospf6 route json", isjson=True)
    assert "routes" in out, "%s: no routes in %s" % (router.name, out)
    return {
        prefix: paths[0]["pathType"]
        for prefix, paths in out["routes"].items()
        if paths and paths[0].get("isBestRoute")
    }


@retry(retry_timeout=60, retry_sleep=0.5)
def wait_routes(router, present, absent):
    """router holds present (prefix to path type) and none of absent."""
    got = routes(router)
    wrong = {p: got.get(p) for p, kind in present.items() if got.get(p) != kind}
    there = [p for p in absent if p in got]
    if wrong or there:
        return "%s has %s: wrong or missing %s, unwanted %s" % (
            router.name,
            got,
            wrong,
            there,
        )
    return None


def ospf6d_maps(router):
    """The route-maps ospf6d shows. None when ospf6d did not answer."""
    out = router.vtysh_cmd("show route-map json", isjson=True, daemon="ospf6d")
    if not isinstance(out, dict) or "ospf6d" not in out:
        return None
    return out["ospf6d"]


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_ospf6d_map(router, name, present):
    maps = ospf6d_maps(router)
    if maps is None:
        return "ospf6d did not answer"
    return None if (name in maps) == present else "ospf6d shows %s" % maps


def start(router, names, replay_config=True):
    error = router.net.startRouterDaemons(names, replay_config=replay_config)
    assert error == "", "%s: starting %s: %s" % (router.name, names, error)
    if replay_config:
        config_loads_ok(router)


def test_converged(tgen):
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    assert wait_routes(r2, {A: "E1", C: "E1", L30: "IE"}, [B, L31]) is None
    assert wait_routes(r1, {L30: "IA", L31: "IA"}, []) is None
    assert wait_ospf6d_map(r1, "RS", True) is None


def test_list_edit_changes_routes(tgen):
    "An entry added to PL and to EX through mgmtd: r2 gets B and lo 31."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    config(
        r1,
        "configure terminal\n"
        "ipv6 prefix-list PL seq 15 permit 2001:db8:2::/64\n"
        "ipv6 access-list EX seq 10 permit 2001:db8:31::1/128\n",
    )
    assert (
        wait_routes(r2, {A: "E1", B: "E1", C: "E1", L30: "IE", L31: "IE"}, []) is None
    )
    config(
        r1,
        "configure terminal\n"
        "no ipv6 prefix-list PL seq 15 permit 2001:db8:2::/64\n"
        "no ipv6 access-list EX seq 10 permit 2001:db8:31::1/128\n",
    )
    assert wait_routes(r2, {A: "E1", C: "E1", L30: "IE"}, [B, L31]) is None


def test_bound_objects_removed_deny(tgen):
    """RS and EX removed while bound: r2 gets no external and no prefix of
    area 1. Both back: r2 gets the same routes again."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    config(r1, "configure terminal\nno route-map RS\nno ipv6 access-list EX\n")
    assert wait_ospf6d_map(r1, "RS", False) is None
    assert wait_routes(r2, {}, [A, B, C, L30, L31]) is None
    config(
        r1,
        "configure terminal\n"
        + RS_TEXT
        + "ipv6 access-list EX seq 5 permit 2001:db8:30::1/128\n",
    )
    assert wait_routes(r2, {A: "E1", C: "E1", L30: "IE"}, [B, L31]) is None


def test_advertise_list_edit(tgen):
    """An entry of r3's AP removed through r3's mgmtd: r3 no longer
    advertises lo 31. Back: r1 gets it again."""
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    config(
        r3,
        "configure terminal\nno ipv6 prefix-list AP seq 10 permit 2001:db8:31::1/128\n",
    )
    assert wait_routes(r1, {L30: "IA"}, [L31]) is None
    config(
        r3,
        "configure terminal\nipv6 prefix-list AP seq 10 permit 2001:db8:31::1/128\n",
    )
    assert wait_routes(r1, {L30: "IA", L31: "IA"}, []) is None


def test_ospf6d_restarted_alone(tgen):
    """ospf6d restarted alone on r1 (integrated) and on r3 (own file): each
    gets the same objects from mgmtd, r1 and r2 the same routes."""
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    r1.net.killRouterDaemons(["ospf6d"])
    start(r1, ["ospf6d"])
    assert wait_ospf6d_map(r1, "RS", True) is None
    assert wait_routes(r2, {A: "E1", C: "E1", L30: "IE"}, [B, L31]) is None
    r3.net.killRouterDaemons(["ospf6d"])
    start(r3, ["ospf6d"], replay_config=False)
    assert wait_routes(r1, {L30: "IA", L31: "IA"}, []) is None
    assert wait_routes(r2, {A: "E1", C: "E1", L30: "IE"}, [B, L31]) is None


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
