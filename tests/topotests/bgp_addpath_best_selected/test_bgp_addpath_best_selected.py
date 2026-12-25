#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright (c) 2023 by
# Donatas Abraitis <donatas@opensourcerouting.org>
#

"""
Test if Add-Path best selected paths are announced per neighbor.
"""

import os
import sys
import json
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok, vrf_xpath
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.bgpd]


def build_topo(tgen):
    for routern in range(1, 8):
        tgen.add_router("r{}".format(routern))

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r3"])
    switch.add_link(tgen.gears["r4"])
    switch.add_link(tgen.gears["r5"])
    switch.add_link(tgen.gears["r6"])

    switch = tgen.add_switch("s3")
    switch.add_link(tgen.gears["r7"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    for _, (rname, router) in enumerate(router_list.items(), 1):
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(rname)),
            daemons=["zebra", ("bgpd", "--model")],
        )

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def test_bgp_addpath_best_selected():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    r7 = tgen.gears["r7"]

    def _bgp_converge():
        output = json.loads(r2.vtysh_cmd("show bgp ipv4 unicast 172.16.16.254/32 json"))
        expected = {
            "paths": [
                {
                    "aspath": {
                        "string": "65006",
                    },
                    "weight": 6,
                },
                {
                    "aspath": {
                        "string": "65005",
                    },
                    "weight": 5,
                },
                {
                    "aspath": {
                        "string": "65004",
                    },
                    "weight": 4,
                },
                {
                    "aspath": {
                        "string": "65003",
                    },
                    "weight": 3,
                },
            ]
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_bgp_converge)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "Can't converge initially"

    def r1_check_bgp_received_routes_from_r2():
        output = json.loads(
            r1.vtysh_cmd("show bgp ipv4 neighbors 192.168.1.2 routes json")
        )
        expected = {
            "routes": {
                "172.16.16.254/32": [
                    {
                        "valid": True,
                        "path": "65002 65005",
                    },
                    {
                        "valid": True,
                        "path": "65002 65006",
                    },
                ]
            },
            "totalRoutes": 1,
            "totalPaths": 2,
        }

        return topotest.json_cmp(output, expected)

    test_func = functools.partial(r1_check_bgp_received_routes_from_r2)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert (
        result is None
    ), "Received more/less Add-Path best paths, but should be ONLY 1+1 (real best path)"

    def r7_check_bgp_received_routes_from_r2():
        output = json.loads(
            r7.vtysh_cmd("show bgp ipv4 neighbors 192.168.7.2 routes json")
        )
        expected = {
            "routes": {
                "172.16.16.254/32": [
                    {
                        "valid": True,
                        "path": "65002 65004",
                    },
                    {
                        "valid": True,
                        "path": "65002 65005",
                    },
                    {
                        "valid": True,
                        "path": "65002 65006",
                    },
                ]
            },
            "totalRoutes": 1,
            "totalPaths": 3,
        }

        return topotest.json_cmp(output, expected)

    test_func = functools.partial(r7_check_bgp_received_routes_from_r2)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert (
        result is None
    ), "Received more/less Add-Path best paths, but should be ONLY 2+1 (real best path)"


def test_bgp_addpath_best_selected_best_withdrawn():
    """
    r6's path, the best, goes away. r1 (best-selected-count 1) gets the new
    best and the next path, r7 (best-selected-count 2) the new best and the
    next two: the withdrawn path takes no place among the additional paths.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    r7 = tgen.gears["r7"]

    tree = {"neighbor": [{"address": "192.168.2.6", "admin-state": "disable"}]}
    data = {"frr-vrf:vrf": [{"name": "default", "frr-bgp:bgp": tree}]}
    edit_ok(r2, "merge", vrf_xpath("default"), data)

    def _received(router, neighbor, paths):
        output = json.loads(
            router.vtysh_cmd("show bgp ipv4 neighbors %s routes json" % neighbor)
        )
        expected = {
            "routes": {
                "172.16.16.254/32": [{"valid": True, "path": path} for path in paths]
            },
            "totalRoutes": 1,
            "totalPaths": len(paths),
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(
        _received, r1, "192.168.1.2", ["65002 65005", "65002 65004"]
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r1 should get the new best path and the next one"

    test_func = functools.partial(
        _received, r7, "192.168.7.2", ["65002 65005", "65002 65004", "65002 65003"]
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r7 should get the new best path and the next two"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
