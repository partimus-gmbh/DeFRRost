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
from lib.policy_statements import ROOT, entry, policy, statement
from lib.mgmt_edit import edit_ok, edits_ok, vrf_xpath
from lib.topogen import Topogen, get_topogen

pytestmark = [
    pytest.mark.bgpd,
]


BGP = vrf_xpath("default", "/frr-bgp:bgp")


def setup_module(mod):
    topodef = {"s1": ("r1",)}
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    for router in router_list.values():
        router.load_frr_config(daemons=["zebra", ("bgpd", "--model")])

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
        expected = {"zebra": {}, "bgpd": {}}
        for weight in range(1, 5):
            expected["zebra"]["test%d" % weight] = {
                "invoked": 0,
                "useCount": 0,
                "rules": [
                    {
                        "sequenceNumber": 1,
                        "name": "10",
                        "type": "accept",
                        "invoked": 0,
                        "inactiveClauses": [
                            {
                                "clause": "weight",
                                "reason": "not applied by this daemon",
                            }
                        ],
                        "matchClauses": [],
                        "setClauses": [],
                    }
                ],
            }

        return topotest.json_cmp(output, expected, exact=True)

    test_func = functools.partial(_check_unused_route_maps)
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, "There are some unused route-maps"


def route_map(name, weight):
    "The route-map name, entry 10 permits and sets weight."
    return policy(statement(name, entry(10, {}, {"weight": weight})))


def test_counts_follow_the_bindings():
    """bgpd counts the bindings of a policy: test4 and test5, which comes with
    its binding, change places at a redistribution, and test3 is bound there too."""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    connected = BGP + (
        "/address-family/ipv4-unicast/redistribute[protocol='connected']"
    )

    def _redistributed(*names):
        data = {"protocol": "connected", "policy": list(names)}
        return "replace", connected, {"frr-bgp:redistribute": [data]}

    def _bgpd_counts(want):
        unused = json.loads(r1.vtysh_cmd("show route-map-unused json"))
        if "bgpd" not in unused:
            return "no bgpd in show route-map-unused: %s" % unused
        listed = {name for name in want if name in unused["bgpd"]}
        if listed != {name for name in want if not want[name]}:
            return "bgpd lists %s unused, not as in %s" % (sorted(listed), want)
        output = r1.vtysh_cmd("show route-map json", isjson=True, daemon="bgpd")
        if not isinstance(output, dict) or "bgpd" not in output:
            return "bgpd did not answer: %s" % output
        held = output["bgpd"]
        uses = {name: held.get(name, {}).get("useCount") for name in want}
        return None if uses == want else "bgpd counts %s, not %s" % (uses, want)

    def _expect(**want):
        test_func = functools.partial(_bgpd_counts, want)
        _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
        assert result is None, result

    _expect(test1=1, test2=1, test3=1, test4=1)

    edits_ok(
        r1,
        [("merge", ROOT, route_map("test5", 5)), _redistributed("test5", "test3")],
    )
    _expect(test1=1, test2=1, test3=2, test4=0, test5=1)

    edit_ok(r1, *_redistributed("test4"))
    _expect(test1=1, test2=1, test3=1, test4=1, test5=0)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
