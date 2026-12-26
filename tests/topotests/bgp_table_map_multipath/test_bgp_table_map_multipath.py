#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A rib-route-map that denies the best of two multipaths.

r1 has a prefix from r2 and r3, and r2's path is the best one. The map of r1
denies it and permits the one of r3, so the route goes through r3 alone,
however zebra came to it: by the paths, by the map that is set or changed, or
by everything that bgpd tells a zebra that is new.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.mgmt_edit import config_loads_ok, edit_ok, vrf_xpath
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

PREFIX = "10.9.0.0/24"
MAP = vrf_xpath("default", "/frr-bgp:bgp/address-family/ipv4-unicast/rib-route-map")
R2, R3 = "10.255.0.2", "10.255.0.3"


def setup_module(mod):
    "Sets up the pytest environment"
    tgen = Topogen({"s1": ("r1", "r2", "r3")}, mod.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()


def teardown_module(_mod):
    "Teardown the pytest environment"
    get_topogen().stop_topology()


def _table_map(value):
    "Set the map of r1, None removes it"
    r1 = get_topogen().gears["r1"]
    if value is None:
        edit_ok(r1, "remove", MAP)
        return
    family = {"address-family": {"ipv4-unicast": {"rib-route-map": value}}}
    entry = {"name": "default", "frr-bgp:bgp": family}
    edit_ok(r1, "merge", vrf_xpath("default"), {"frr-vrf:vrf": [entry]})


def _goes_through(gateways, when):
    "r1's kernel has the prefix through these gateways"
    r1 = get_topogen().gears["r1"]

    def _look():
        found = []
        for route in json.loads(r1.run("ip -j route show %s" % PREFIX) or "[]"):
            hops = route.get("nexthops", [route])
            found += [hop.get("gateway") for hop in hops]
        return sorted(found)

    ok, got = topotest.run_and_expect(_look, sorted(gateways), count=60, wait=1)
    paths = r1.vtysh_cmd("show bgp ipv4 unicast %s json" % PREFIX)
    assert ok, "%s: %s through %s, not %s, %s" % (when, PREFIX, got, gateways, paths)


def test_both_paths_without_a_map():
    "The configuration loaded, and the route goes through both"
    for router in get_topogen().routers().values():
        config_loads_ok(router)
    _goes_through([R2, R3], "without a map")
    r1 = get_topogen().gears["r1"]
    out = json.loads(r1.vtysh_cmd("show bgp ipv4 unicast %s json" % PREFIX))
    best = [
        path["nexthops"][0]["ip"]
        for path in out["paths"]
        if path.get("bestpath", {}).get("overall")
    ]
    assert best == [R2], "the case needs r2's path as the best one, it is %s" % best


def test_map_that_is_set():
    "The map comes while the route is there"
    _table_map("TableMap")
    _goes_through([R3], "with the map")


def test_zebra_that_is_new():
    "zebra starts again and is told all routes"
    tgen = get_topogen()
    _table_map("TableMap")
    kill_router_daemons(tgen, "r1", ["zebra"])
    start_router_daemons(tgen, "r1", ["zebra"])
    _goes_through([R3], "behind a restart of zebra")


def test_map_that_goes():
    "Without the map the route goes through both again"
    _table_map(None)
    _goes_through([R2, R3], "the map is gone")


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
