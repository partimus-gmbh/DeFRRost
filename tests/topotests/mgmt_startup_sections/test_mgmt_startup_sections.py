#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The files mgmtd reads at a start describe one configuration together, the
YANG sections of the per-daemon files included.

r1 keeps its configuration per daemon, each file with a section of its
own: zebra.conf the route-map RZ and the BGP instance (AS 65001),
staticd.conf the prefix-list PS, mgmtd.conf the access-list AM, the
route-map RM and the input queue limit of all BGP instances. r2 holds the
same in one section of an integrated frr.conf. r3 and r4 hold what r1 and
r2 hold, each file with the line "end" before its section, as "show
running-config" prints it. All run bgpd --model. After the start,
mgmtd's running data, zebra and bgpd hold all of it on each router.

    r1, r2, r3, r4 --- s1
"""

import os
import re

import pytest
from lib.policy_model import FILTER, ROUTE_MAP, running
from lib.topogen import Topogen, TopoRouter
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

ROUTERS = ["r1", "r2", "r3", "r4"]
ROUTE_MAPS = ["RM", "RZ"]
PREFIX_LISTS = ["PS"]
ACCESS_LISTS = ["AM"]
AS = 65001
INQ_LIMIT = 100
# the daemons that get route-maps and lists from mgmtd
POLICY_DAEMONS = ["zebra", "bgpd"]


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": tuple(ROUTERS)}, request.module.__name__)
    tgen.start_topology()
    for name in ("r1", "r3"):
        router = tgen.gears[name]
        path = os.path.join(CWD, name)
        router.load_config(TopoRouter.RD_ZEBRA, os.path.join(path, "zebra.conf"))
        router.load_config(TopoRouter.RD_STATIC, os.path.join(path, "staticd.conf"))
        # after zebra, which copies its file to mgmtd.conf
        router.load_config(TopoRouter.RD_MGMTD, os.path.join(path, "mgmtd.conf"))
        router.load_config(TopoRouter.RD_BGP, None, "--model")
    for name in ("r2", "r4"):
        tgen.gears[name].load_frr_config(
            os.path.join(CWD, name, "frr.conf"),
            extra_daemons=[("bgpd", "--model"), "staticd"],
        )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def names(node, module, kind):
    "The names of the objects of kind in module in mgmtd's running data."
    return sorted(entry["name"] for entry in running(node, module).get(kind, []))


@pytest.mark.parametrize("router", ROUTERS)
def test_running_holds_every_section(tgen, router):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    node = tgen.gears[router]

    @retry(retry_timeout=30)
    def check():
        got = {
            "route-map": names(node, ROUTE_MAP, "route-map"),
            "prefix-list": names(node, FILTER, "prefix-list"),
            "access-list": names(node, FILTER, "access-list"),
        }
        want = {
            "route-map": ROUTE_MAPS,
            "prefix-list": PREFIX_LISTS,
            "access-list": ACCESS_LISTS,
        }
        assert got == want, "running policy of %s" % router
        l3vpn = running(node, "frr-services:services").get("l3vpn", [])
        ases = [vrf.get("frr-bgp:bgp", {}).get("autonomous-system") for vrf in l3vpn]
        assert ases == [AS], "running BGP instances of %s: %s" % (router, l3vpn)
        limit = (
            running(node, "frr-bgp:bgp")
            .get("all-instances", {})
            .get("input-queue-limit")
        )
        assert limit == INQ_LIMIT, "running input queue limit of %s" % router

    check()


def daemon_objects(node, daemon):
    "The route-maps, prefix-lists and access-lists daemon holds."
    got = {}
    out = node.vtysh_cmd("show route-map", daemon=daemon)
    got["route-map"] = sorted(re.findall(r"^route-map: (\S+) ", out, re.M))
    out = node.vtysh_cmd("show ip prefix-list", daemon=daemon)
    got["prefix-list"] = sorted(re.findall(r"ip prefix-list (\S+):", out))
    out = node.vtysh_cmd("show ip access-list", daemon=daemon)
    got["access-list"] = sorted(re.findall(r"access list (\S+)$", out, re.M))
    return got


@pytest.mark.parametrize("daemon", POLICY_DAEMONS)
@pytest.mark.parametrize("router", ROUTERS)
def test_each_daemon_holds_every_section(tgen, router, daemon):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    node = tgen.gears[router]
    want = {
        "route-map": ROUTE_MAPS,
        "prefix-list": PREFIX_LISTS,
        "access-list": ACCESS_LISTS,
    }

    @retry(retry_timeout=30)
    def check():
        got = daemon_objects(node, daemon)
        assert got == want, "%s of %s" % (daemon, router)

    check()


@pytest.mark.parametrize("router", ROUTERS)
def test_bgpd_runs_the_bgp_of_every_section(tgen, router):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    node = tgen.gears[router]
    want = ["router bgp %d" % AS, "bgp input-queue-limit %d" % INQ_LIMIT]

    @retry(retry_timeout=30)
    def check():
        lines = [
            line.strip() for line in node.vtysh_cmd("show bgp state-text").splitlines()
        ]
        missing = [line for line in want if line not in lines]
        assert not missing, "bgpd of %s lacks %s" % (router, missing)

    check()


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
