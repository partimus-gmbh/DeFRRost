#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
isisd gets its route-maps, access-lists and prefix-lists from mgmtd.

r1 (integrated configuration) redistributes static routes into level 2
through the route-map RS, which matches the prefix-list PL. r2 keeps its
IS-IS configuration in isisd.conf and observes.

    r1 --- s1 --- r2
"""

import os

import pytest
from lib.mgmt_edit import config_loads_ok, native_edit_ok
from lib.topogen import Topogen, TopoRouter
from munet.testing.util import retry

pytestmark = [pytest.mark.isisd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

A, B, C = "10.1.1.0/24", "10.1.2.0/24", "10.1.3.0/24"
PL_XPATH = "/frr-filter:lib/prefix-list[type='ipv4'][name='PL']"
RS_XPATH = "/frr-route-map:lib/route-map[name='RS']"
RS = {
    "frr-route-map:lib": {
        "route-map": [
            {
                "name": "RS",
                "entry": [
                    {
                        "sequence": 10,
                        "action": "permit",
                        "match-condition": [
                            {
                                "condition": "frr-route-map:ipv4-prefix-list",
                                "rmap-match-condition": {"list-name": "PL"},
                            }
                        ],
                        "set-action": [
                            {
                                "action": "frr-route-map:set-metric",
                                "rmap-set-action": {"value": 77},
                            }
                        ],
                    }
                ],
            }
        ]
    }
}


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
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    r2 = tgen.gears["r2"]
    r2.load_config(TopoRouter.RD_ZEBRA, os.path.join(CWD, "r2/zebra.conf"))
    r2.load_config(TopoRouter.RD_MGMTD, None)
    r2.load_config(TopoRouter.RD_STATIC, None)
    r2.load_config(TopoRouter.RD_ISIS, os.path.join(CWD, "r2/isisd.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def isis_routes(router):
    """The IS-IS routes of router's RIB. Fails on a show that is not a
    RIB."""
    out = router.vtysh_cmd("show ip route isis json", isjson=True)
    assert isinstance(out, dict), "%s: no RIB in %s" % (router.name, out)
    return set(out)


@retry(retry_timeout=60, retry_sleep=0.5)
def wait_routes(router, present, absent):
    got = isis_routes(router)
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
def wait_isisd_map(router, name, present):
    out = router.vtysh_cmd("show route-map json", isjson=True, daemon="isisd")
    if not isinstance(out, dict) or "isisd" not in out:
        return "isisd did not answer: %s" % out
    maps = out["isisd"]
    return None if (name in maps) == present else "isisd shows %s" % maps


def test_converged(tgen):
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    assert wait_routes(r2, [A, C], [B]) is None
    assert wait_isisd_map(r1, "RS", True) is None


def test_list_edit_changes_routes(tgen):
    "An entry added to PL through mgmtd and removed again: r2 follows."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    native_edit_ok(r1, "merge", "/", pl((15, B)))
    assert wait_routes(r2, [A, B, C], []) is None
    native_edit_ok(r1, "remove", PL_XPATH + "/entry[sequence='15']")
    assert wait_routes(r2, [A, C], [B]) is None


def test_bound_map_removed_denies(tgen):
    """RS removed while bound: r2 gets none of the static routes. Back:
    r2 gets the same routes again."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    native_edit_ok(r1, "remove", RS_XPATH)
    assert wait_isisd_map(r1, "RS", False) is None
    assert wait_routes(r2, [], [A, B, C]) is None
    native_edit_ok(r1, "merge", "/", RS)
    assert wait_routes(r2, [A, C], [B]) is None


def test_isisd_restarted_alone(tgen):
    "isisd restarted alone on r1 gets the same objects, r2 the same routes."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r1.net.killRouterDaemons(["isisd"])
    error = r1.net.startRouterDaemons(["isisd"])
    assert error == "", "starting isisd: %s" % error
    config_loads_ok(r1)
    assert wait_isisd_map(r1, "RS", True) is None
    assert wait_routes(r2, [A, C], [B]) is None


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
