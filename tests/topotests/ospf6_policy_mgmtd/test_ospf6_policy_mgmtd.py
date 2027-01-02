#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
ospf6d gets its policies, prefix lists and access lists from mgmtd.

r1 redistributes static routes by the policy RS, which takes those of
the prefix list PL and sets external type 1, and is the ABR of area 1,
whose prefixes it announces into area 0 through the export-list EX. r3
advertises the addresses of lo that the prefix list AP has. r2 observes.

    r2 --- s1 --- r1 --- s2 --- r3
         area 0        area 1
"""

import os

import pytest
from lib.mgmt_edit import config_loads_ok, edits_ok, native_edit_ok
from lib.policy_statements import (
    ACCESS_LISTS,
    ROOT,
    access_list,
    access_lists,
    at_access_list,
    at_prefix_list,
    at_statement,
    entry,
    policy,
    prefix_list,
    statement,
    written,
)
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.ospf6d, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

A, B, C = "2001:db8:1::/64", "2001:db8:2::/64", "2001:db8:3::/64"
L30, L31 = "2001:db8:30::1/128", "2001:db8:31::1/128"
RS = statement("RS", entry(10, {"prefix-list": "PL"}, {"metric-type": "type-1"}))


def export_list(*entries):
    "The data of EX with entries, (sequence, prefix) each."
    held = [(sequence, "permit", prefix) for sequence, prefix in entries]
    return access_lists(access_list("ipv6", "EX", *held))


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r1", "r3")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.gears["r2"].load_frr_config(os.path.join(CWD, "r2/frr.conf"))
    tgen.gears["r3"].load_frr_config(
        os.path.join(CWD, "r3/frr.conf"), daemons=["zebra", "ospf6d"]
    )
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


def start(router, names, replay_config=True):
    error = router.net.startRouterDaemons(names, replay_config=replay_config)
    assert error == "", "%s: starting %s: %s" % (router.name, names, error)
    if replay_config:
        config_loads_ok(router)


def test_converged(tgen):
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    assert wait_routes(r2, {A: "E1", C: "E1", L30: "IE"}, [B, L31]) is None
    assert wait_routes(r1, {L30: "IA", L31: "IA"}, []) is None


def list_edit_changes_routes(tgen):
    "An entry added to PL and to EX in one commit: r2 gets B and lo 31."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    edits_ok(
        r1,
        [
            ("merge", ROOT, policy(prefix_list("PL", B))),
            ("merge", ACCESS_LISTS, export_list((10, L31))),
        ],
    )
    assert (
        wait_routes(r2, {A: "E1", B: "E1", C: "E1", L30: "IE", L31: "IE"}, []) is None
    )
    native_edit_ok(r1, "remove", at_prefix_list("PL", B))
    native_edit_ok(r1, "remove", at_access_list("ipv6", "EX", 10))
    assert wait_routes(r2, {A: "E1", C: "E1", L30: "IE"}, [B, L31]) is None


def test_list_edit_changes_routes(tgen):
    list_edit_changes_routes(tgen)


def test_bound_objects_removed_deny(tgen):
    """RS and EX removed while bound: r2 gets no external and no prefix of
    area 1. Both back: r2 gets the same routes again."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    native_edit_ok(r1, "remove", at_statement("RS"))
    native_edit_ok(r1, "remove", at_access_list("ipv6", "EX"))
    assert wait_routes(r2, {}, [A, B, C, L30, L31]) is None
    edits_ok(r1, [written(RS), ("merge", ACCESS_LISTS, export_list((5, L30)))])
    assert wait_routes(r2, {A: "E1", C: "E1", L30: "IE"}, [B, L31]) is None


def test_advertise_list_edit(tgen):
    """An entry of r3's AP removed through r3's mgmtd: r3 no longer
    advertises lo 31. Back: r1 gets it again."""
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    native_edit_ok(r3, "remove", at_prefix_list("AP", L31))
    assert wait_routes(r1, {L30: "IA"}, [L31]) is None
    native_edit_ok(r3, "merge", ROOT, policy(prefix_list("AP", L31)))
    assert wait_routes(r1, {L30: "IA", L31: "IA"}, []) is None


def test_ospf6d_restarted_alone(tgen):
    """ospf6d restarted alone on r1 and on r3, each with its part of frr.conf
    loaded again: each gets the same objects from mgmtd, r1 and r2 the same
    routes. The new process of r1 follows the next edit."""
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    r1.net.killRouterDaemons(["ospf6d"])
    start(r1, ["ospf6d"])
    assert wait_routes(r2, {A: "E1", C: "E1", L30: "IE"}, [B, L31]) is None
    list_edit_changes_routes(tgen)
    r3.net.killRouterDaemons(["ospf6d"])
    start(r3, ["ospf6d"])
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
