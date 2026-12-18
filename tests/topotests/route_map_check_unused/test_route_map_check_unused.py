#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright (c) 2025 by
# Donatas Abraitis <donatas@opensourcerouting.org>
#

import os
import sys
import json
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen, get_topogen

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="needs a form the model refuses by decision: SRv6 (sid export auto route-map, r1/frr.conf:15)"
    ),
]


def setup_module(mod):
    topodef = {"s1": ("r1",)}
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    for router in router_list.values():
        router.load_frr_config()

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def test_route_map_check_unused():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    def _check_unused_route_maps():
        output = json.loads(r1.vtysh_cmd("show route-map-unused json"))
        expected = {
            "zebra": {
                "test1": {
                    "invoked": 0,
                    "disabledOptimization": False,
                    "processedChange": False,
                    "useCount": 0,
                    "rules": [
                        {
                            "sequenceNumber": 10,
                            "type": "permit",
                            "invoked": 0,
                            "cpuTimeMS": 0,
                            "inactiveClauses": [
                                {
                                    "clause": "frr-bgp-route-map:weight",
                                    "reason": "not applied by this daemon",
                                }
                            ],
                            "matchClauses": [],
                            "setClauses": [],
                            "action": "Exit routemap",
                        }
                    ],
                    "cpuTimeMS": 0,
                },
                "test2": {
                    "invoked": 0,
                    "disabledOptimization": False,
                    "processedChange": False,
                    "useCount": 0,
                    "rules": [
                        {
                            "sequenceNumber": 10,
                            "type": "permit",
                            "invoked": 0,
                            "cpuTimeMS": 0,
                            "inactiveClauses": [
                                {
                                    "clause": "frr-bgp-route-map:weight",
                                    "reason": "not applied by this daemon",
                                }
                            ],
                            "matchClauses": [],
                            "setClauses": [],
                            "action": "Exit routemap",
                        }
                    ],
                    "cpuTimeMS": 0,
                },
                "test3": {
                    "invoked": 0,
                    "disabledOptimization": False,
                    "processedChange": False,
                    "useCount": 0,
                    "rules": [
                        {
                            "sequenceNumber": 10,
                            "type": "permit",
                            "invoked": 0,
                            "cpuTimeMS": 0,
                            "inactiveClauses": [
                                {
                                    "clause": "frr-bgp-route-map:weight",
                                    "reason": "not applied by this daemon",
                                }
                            ],
                            "matchClauses": [],
                            "setClauses": [],
                            "action": "Exit routemap",
                        }
                    ],
                    "cpuTimeMS": 0,
                },
                "test4": {
                    "invoked": 0,
                    "disabledOptimization": False,
                    "processedChange": False,
                    "useCount": 0,
                    "rules": [
                        {
                            "sequenceNumber": 10,
                            "type": "permit",
                            "invoked": 0,
                            "cpuTimeMS": 0,
                            "inactiveClauses": [
                                {
                                    "clause": "frr-bgp-route-map:weight",
                                    "reason": "not applied by this daemon",
                                }
                            ],
                            "matchClauses": [],
                            "setClauses": [],
                            "action": "Exit routemap",
                        }
                    ],
                    "cpuTimeMS": 0,
                },
            },
            "bgpd": {},
        }

        return topotest.json_cmp(output, expected, exact=True)

    test_func = functools.partial(_check_unused_route_maps)
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, "There are some unused route-maps"


def route_map(name, weight):
    "The route-map name, entry 10 permits and sets weight."
    set_weight = {
        "action": "frr-bgp-route-map:weight",
        "rmap-set-action": {"frr-bgp-route-map:weight": weight},
    }
    entry = {"sequence": 10, "action": "permit", "set-action": [set_weight]}
    return {"frr-route-map:lib": {"route-map": [{"name": name, "entry": [entry]}]}}


def test_route_map_bound_before_it_exists():
    """bgpd counts a route-map that comes after its binding: test3 and
    test4 deleted and added again, and test5 bound before it exists."""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    for name in ("test3", "test4"):
        edit_ok(r1, "delete", "/frr-route-map:lib/route-map[name='%s']" % name)
    r1.vtysh_cmd(
        """
    configure terminal
    router bgp 65000
     address-family ipv4 unicast
      neighbor r1-eth0 route-map test5 out
    """
    )
    for name, weight in (("test3", 3), ("test4", 4), ("test5", 5)):
        edit_ok(r1, "merge", "/frr-route-map:lib", route_map(name, weight))

    def _bgpd_unused():
        output = json.loads(r1.vtysh_cmd("show route-map-unused json"))
        if "bgpd" not in output:
            return "no bgpd in show route-map-unused: %s" % output
        unused = {"test3", "test4", "test5"} & set(output["bgpd"])
        return "bgpd lists %s unused" % sorted(unused) if unused else None

    _, result = topotest.run_and_expect(_bgpd_unused, None, count=20, wait=1)
    assert result is None, result

    def _bgpd_uses():
        output = r1.vtysh_cmd("show route-map json", isjson=True, daemon="bgpd")
        if not isinstance(output, dict) or "bgpd" not in output:
            return "bgpd did not answer: %s" % output
        uses = {}
        for name in ("test3", "test4", "test5"):
            if name not in output["bgpd"]:
                return "bgpd has no route-map %s: %s" % (name, output)
            uses[name] = output["bgpd"][name].get("useCount")
        want = {"test3": 1, "test4": 1, "test5": 1}
        return None if uses == want else "bgpd counts %s, not %s" % (uses, want)

    _, result = topotest.run_and_expect(_bgpd_uses, None, count=20, wait=1)
    assert result is None, result


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
