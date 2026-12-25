#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
babeld gets its access-lists and prefix-lists from mgmtd.

r1 redistributes the networks of its stub links s2, s3 and s4 into Babel
and sends r2 only those the outbound distribute-list of r1-eth0, the
prefix-list PL, permits. r2 observes. A change of PL retracts at once what
PL no longer permits. r1 also holds a route-map, RM: babeld applies
no route-map and takes only the lists from mgmtd.

    s2, s3, s4 --- r1 --- s1 --- r2
"""

import os

import pytest
from lib.mgmt_edit import config_loads_ok, native_edit_ok
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.babeld, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

A, B, C = "10.1.1.0/24", "10.1.2.0/24", "10.1.3.0/24"
PL_XPATH = "/frr-filter:lib/prefix-list[type='ipv4'][name='PL']"


def pl(*entries):
    "The prefix-list PL with entries, (sequence, prefix) each, as model data."
    return {
        "frr-filter:lib": {
            "prefix-list": [
                {
                    "type": "ipv4",
                    "name": "PL",
                    "entry": [
                        {"sequence": seq, "action": "permit", "ipv4-prefix": prefix}
                        for seq, prefix in entries
                    ],
                }
            ]
        }
    }


@pytest.fixture(scope="module")
def tgen(request):
    topo = {"s1": ("r1", "r2"), "s2": ("r1",), "s3": ("r1",), "s4": ("r1",)}
    tgen = Topogen(topo, request.module.__name__)
    tgen.start_topology()
    for name in ("r1", "r2"):
        tgen.gears[name].load_frr_config(os.path.join(CWD, name, "frr.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def babel_routes(router):
    """The Babel routes of router's RIB that forward: a retracted route
    stays a while with an unreachable nexthop. Fails on a show that is not
    a RIB."""
    out = router.vtysh_cmd("show ip route babel json", isjson=True)
    assert isinstance(out, dict), "%s: no RIB in %s" % (router.name, out)
    return {
        prefix
        for prefix, entries in out.items()
        for entry in entries
        for nh in entry.get("nexthops", [])
        if nh.get("ip")
        and not (nh.get("unreachable") or nh.get("reject") or nh.get("blackhole"))
    }


@retry(retry_timeout=90, retry_sleep=1)
def wait_routes(router, present, absent):
    got = babel_routes(router)
    missing = [p for p in present if p not in got]
    there = [p for p in absent if p in got]
    if missing or there:
        return "%s has %s: missing %s, unwanted %s" % (
            router.name,
            sorted(got),
            missing,
            there,
        )
    return None


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_babeld_list(router, name, present):
    out = router.vtysh_cmd("show ip prefix-list json", isjson=True, daemon="babeld")
    if not isinstance(out, dict):
        return "babeld did not answer: %s" % out
    lists = out.get("babeld", out)
    return None if (name in lists) == present else "babeld shows %s" % out


def test_converged(tgen):
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    assert wait_routes(r2, [A, C], [B]) is None
    assert wait_babeld_list(r1, "PL", True) is None


def test_list_edit_changes_routes(tgen):
    "An entry added to PL through mgmtd and removed again: r2 follows."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    native_edit_ok(r1, "merge", "/", pl((15, B)))
    assert wait_routes(r2, [A, B, C], []) is None
    native_edit_ok(r1, "remove", PL_XPATH + "/entry[sequence='15']")
    assert wait_routes(r2, [A, C], [B]) is None


def test_bound_list_removed_denies(tgen):
    """PL removed while bound: r2 gets none of the stub networks. Back:
    r2 gets the same routes again."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    native_edit_ok(r1, "remove", PL_XPATH)
    assert wait_babeld_list(r1, "PL", False) is None
    assert wait_routes(r2, [], [A, B, C]) is None
    native_edit_ok(r1, "merge", "/", pl((5, A), (10, C)))
    assert wait_routes(r2, [A, C], [B]) is None


def test_babeld_restarted_alone(tgen):
    "babeld restarted alone on r1 gets the same lists, r2 the same routes."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r1.net.killRouterDaemons(["babeld"])
    error = r1.net.startRouterDaemons(["babeld"])
    assert error == "", "starting babeld: %s" % error
    config_loads_ok(r1)
    assert wait_babeld_list(r1, "PL", True) is None
    assert wait_routes(r2, [A, C], [B]) is None


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
